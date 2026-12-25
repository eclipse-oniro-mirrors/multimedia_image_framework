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

#include <memory>
#include "exif_metadata.h"
#include "xtstyle_metadata.h"
#include "rfdatab_metadata.h"
#include "picture.h"
#include "pixel_yuv.h"
#include "pixel_yuv_ext.h"
#include "image_trace.h"
#include "image_utils.h"
#include "image_log.h"
#include "image_func_timer.h"
#include "image_source.h"
#include "media_errors.h"                                                // Operation success
#ifdef IMAGE_COLORSPACE_FLAG
#include "color_space.h"
#endif
#include "surface_buffer.h"
#include "securec.h"
#include "tiff_parser.h"
#include "metadata_helper.h"
#include "v1_0/cm_color_space.h"
#include "vpe_utils.h"
#include "image_system_properties.h"
#include "color_utils.h"

namespace OHOS {
namespace Media {
using namespace OHOS::HDI::Display::Graphic::Common::V1_0;
namespace {
    static const std::map<int32_t, PixelFormat> PIXEL_FORMAT_MAP = {
        { GRAPHIC_PIXEL_FMT_RGBA_8888, PixelFormat::RGBA_8888 },
        { GRAPHIC_PIXEL_FMT_YCBCR_420_SP, PixelFormat::NV12 },
        { GRAPHIC_PIXEL_FMT_YCRCB_420_SP, PixelFormat::NV21 },
        { GRAPHIC_PIXEL_FMT_RGBA_1010102, PixelFormat::RGBA_1010102 },
        { GRAPHIC_PIXEL_FMT_BGRA_8888, PixelFormat::BGRA_8888 },
        { GRAPHIC_PIXEL_FMT_RGB_888, PixelFormat::RGB_888 },
        { GRAPHIC_PIXEL_FMT_RGB_565, PixelFormat::RGB_565 },
        { GRAPHIC_PIXEL_FMT_RGBA16_FLOAT, PixelFormat::RGBA_F16 },
        { GRAPHIC_PIXEL_FMT_YCBCR_P010, PixelFormat::YCBCR_P010 },
        { GRAPHIC_PIXEL_FMT_YCRCB_P010, PixelFormat::YCRCB_P010 },
        { GRAPHIC_PIXEL_FMT_Y8, PixelFormat::Y8 },
    };

    static const std::map<CM_ColorSpaceType, ColorSpace> CM_COLORSPACE_MAP = {
        { CM_COLORSPACE_NONE, ColorSpace::UNKNOWN },
        { CM_BT709_FULL, ColorSpace::ITU_709 },
        { CM_BT2020_HLG_FULL, ColorSpace::ITU_2020 },
        { CM_BT2020_PQ_FULL, ColorSpace::ITU_2020 },
        { CM_BT709_LIMIT, ColorSpace::ITU_709 },
        { CM_BT2020_HLG_LIMIT, ColorSpace::ITU_2020 },
        { CM_BT2020_PQ_LIMIT, ColorSpace::ITU_2020 },
        { CM_SRGB_FULL, ColorSpace::SRGB },
        { CM_P3_FULL, ColorSpace::DISPLAY_P3 },
        { CM_P3_HLG_FULL, ColorSpace::DISPLAY_P3 },
        { CM_P3_PQ_FULL, ColorSpace::DISPLAY_P3 },
        { CM_ADOBERGB_FULL, ColorSpace::ADOBE_RGB_1998 },
        { CM_SRGB_LIMIT, ColorSpace::SRGB },
        { CM_P3_LIMIT, ColorSpace::DISPLAY_P3 },
        { CM_P3_HLG_LIMIT, ColorSpace::DISPLAY_P3 },
        { CM_P3_PQ_LIMIT, ColorSpace::DISPLAY_P3 },
        { CM_ADOBERGB_LIMIT, ColorSpace::ADOBE_RGB_1998 },
        { CM_LINEAR_SRGB, ColorSpace::LINEAR_SRGB },
        { CM_LINEAR_BT709, ColorSpace::ITU_709 },
        { CM_LINEAR_P3, ColorSpace::DISPLAY_P3 },
        { CM_LINEAR_BT2020, ColorSpace::ITU_2020 },
        { CM_DISPLAY_SRGB, ColorSpace::SRGB },
        { CM_DISPLAY_P3_SRGB, ColorSpace::DISPLAY_P3 },
        { CM_DISPLAY_P3_HLG, ColorSpace::DISPLAY_P3 },
        { CM_DISPLAY_P3_PQ, ColorSpace::DISPLAY_P3 },
        { CM_DISPLAY_BT2020_SRGB, ColorSpace::ITU_2020 },
        { CM_DISPLAY_BT2020_HLG, ColorSpace::ITU_2020 },
        { CM_DISPLAY_BT2020_PQ, ColorSpace::ITU_2020 },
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

    constexpr CM_ColorSpaceInfo HDR_CAPTURE_HDR_COLORSPACE = {
        .primaries = COLORPRIMARIES_BT2020,
        .transfunc = TRANSFUNC_SRGB,
        .matrix = MATRIX_BT2020,
        .range = RANGE_FULL,
    };
    constexpr CM_ColorSpaceInfo HDR_CAPTURE_SDR_P3_COLORSPACE = {
        .primaries = COLORPRIMARIES_P3_D65,
        .transfunc = TRANSFUNC_SRGB,
        .matrix = MATRIX_BT601_N,
        .range = RANGE_FULL,
    };
    constexpr CM_ColorSpaceInfo HDR_CAPTURE_SDR_SRGB_COLORSPACE = {
        .primaries = COLORPRIMARIES_SRGB,
        .transfunc = TRANSFUNC_SRGB,
        .matrix = MATRIX_BT601_N,
        .range = RANGE_FULL,
    };
}
const static uint64_t MAX_AUXILIARY_PICTURE_COUNT = 32;
const static uint64_t MAX_PICTURE_META_TYPE_COUNT = 64;
const static uint64_t MAX_UNMARSHALLING_TOTAL_BYTES = 2ULL * 1024 * 1024 * 1024;

const static int32_t HDR_ALLOC_FORMAT_INVALID = -1;

// Define ExifData malloc max size 1MB
const static uint64_t MAX_EXIFMETADATA_SIZE = 1024 * 1024;
static const uint8_t NUM_0 = 0;
static const uint8_t NUM_1 = 1;
static const uint8_t NUM_2 = 2;
static const std::string EXIF_DATA_SIZE_TAG = "exifDataSize";
static const std::string XMP_DATA_SIZE_TAG = "xmpDataSize";
static const uint64_t MAX_XMPMETADATA_SIZE = 64 * 1024; // 64K

static bool IsYuvFormat(PixelFormat format)
{
    return format == PixelFormat::NV21 || format == PixelFormat::NV12 ||
        format == PixelFormat::YCRCB_P010 || format == PixelFormat::YCBCR_P010 ||
        format == PixelFormat::Y8;
}

static bool IsAlphaFormat(PixelFormat format)
{
    return format == PixelFormat::RGBA_8888 || format == PixelFormat::BGRA_8888 ||
        format == PixelFormat::RGBA_1010102 || format == PixelFormat::RGBA_F16;
}

static PixelFormat SbFormat2PixelFormat(int32_t sbFormat)
{
    auto iter = PIXEL_FORMAT_MAP.find(sbFormat);
    if (iter == PIXEL_FORMAT_MAP.end()) {
        return PixelFormat::UNKNOWN;
    }
    return iter->second;
}

static CM_ColorSpaceType GetCMColorSpaceType(sptr<SurfaceBuffer> buffer)
{
    CHECK_ERROR_RETURN_RET(buffer == nullptr, CM_ColorSpaceType::CM_COLORSPACE_NONE);
    CM_ColorSpaceType type;
    MetadataHelper::GetColorSpaceType(buffer, type);
    return type;
}

static ColorSpace CMColorSpaceType2ColorSpace(CM_ColorSpaceType type)
{
    auto iter = CM_COLORSPACE_MAP.find(type);
    CHECK_ERROR_RETURN_RET(iter == CM_COLORSPACE_MAP.end(), ColorSpace::UNKNOWN);
    return iter->second;
}

#ifdef IMAGE_COLORSPACE_FLAG
static ColorManager::ColorSpaceName CMColorSpaceType2ColorSpaceName(CM_ColorSpaceType type)
{
    auto iter = CM_COLORSPACE_NAME_MAP.find(type);
    CHECK_ERROR_RETURN_RET(iter == CM_COLORSPACE_NAME_MAP.end(), ColorManager::NONE);
    return iter->second;
}
#endif

static ImageInfo MakeImageInfo(int width, int height, PixelFormat pf, AlphaType at, ColorSpace cs)
{
    ImageInfo info;
    info.size.width = width;
    info.size.height = height;
    info.pixelFormat = pf;
    info.alphaType = at;
    info.colorSpace = cs;
    return info;
}

static void SetImageInfoToHdr(std::shared_ptr<PixelMap> &mainPixelMap, std::unique_ptr<PixelMap> &hdrPixelMap)
{
    bool cond = mainPixelMap != nullptr && hdrPixelMap != nullptr;
    if (cond) {
        ImageInfo mainInfo;
        mainPixelMap->GetImageInfo(mainInfo);
        ImageInfo hdrInfo;
        hdrPixelMap->GetImageInfo(hdrInfo);
        hdrInfo.size = mainInfo.size;
        hdrInfo.encodedFormat = mainInfo.encodedFormat;
        hdrPixelMap->SetImageInfo(hdrInfo, true);
    }
}

Picture::~Picture() {}

std::unique_ptr<Picture> Picture::Create(std::shared_ptr<PixelMap> &pixelMap)
{
    if (pixelMap == nullptr) {
        return nullptr;
    }
    std::unique_ptr<Picture> dstPicture = std::make_unique<Picture>();
    if (pixelMap->GetExifMetadata() != nullptr) {
        dstPicture->SetExifMetadata(pixelMap->GetExifMetadata());
    }
    dstPicture->mainPixelMap_ = pixelMap;
    return dstPicture;
}

std::unique_ptr<Picture> Picture::Create(sptr<SurfaceBuffer> &surfaceBuffer)
{
    std::shared_ptr<PixelMap> pixelmap = SurfaceBuffer2PixelMap(surfaceBuffer);
    return Create(pixelmap);
}

std::unique_ptr<PixelMap> Picture::SurfaceBuffer2PixelMap(sptr<OHOS::SurfaceBuffer> &surfaceBuffer)
{
    CHECK_ERROR_RETURN_RET(surfaceBuffer == nullptr, nullptr);
    PixelFormat pixelFormat = SbFormat2PixelFormat(surfaceBuffer->GetFormat());
    ColorSpace colorSpace = CMColorSpaceType2ColorSpace(GetCMColorSpaceType(surfaceBuffer));
    AlphaType alphaType = IsAlphaFormat(pixelFormat) ?
             AlphaType::IMAGE_ALPHA_TYPE_PREMUL : AlphaType::IMAGE_ALPHA_TYPE_OPAQUE;
    void* nativeBuffer = surfaceBuffer.GetRefPtr();
    int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    CHECK_ERROR_RETURN_RET_LOG(err != OHOS::GSERROR_OK, nullptr, "NativeBufferReference failed");

    std::unique_ptr<PixelMap> pixelMap;
    if (IsYuvFormat(pixelFormat)) {
#ifdef EXT_PIXEL
        pixelMap = std::make_unique<PixelYuvExt>();
#else
        pixelMap = std::make_unique<PixelYuv>();
#endif
    } else {
        pixelMap = std::make_unique<PixelMap>();
    }
    CHECK_ERROR_RETURN_RET(pixelMap == nullptr, nullptr);

    ImageInfo imageInfo = MakeImageInfo(surfaceBuffer->GetWidth(),
                                        surfaceBuffer->GetHeight(), pixelFormat, alphaType, colorSpace);
    pixelMap->SetImageInfo(imageInfo, true);
    pixelMap->SetPixelsAddr(surfaceBuffer->GetVirAddr(),
                            nativeBuffer, pixelMap->GetRowBytes() * pixelMap->GetHeight(),
                            AllocatorType::DMA_ALLOC, nullptr);
#ifdef IMAGE_COLORSPACE_FLAG
    ColorManager::ColorSpaceName colorSpaceName =
        CMColorSpaceType2ColorSpaceName(GetCMColorSpaceType(surfaceBuffer));
    pixelMap->InnerSetColorSpace(ColorManager::ColorSpace(colorSpaceName));
#endif
    if (IsYuvFormat(pixelFormat)) {
        ImageUtils::SetYuvDataInfo(pixelMap, surfaceBuffer);
    }
    return pixelMap;
}

std::shared_ptr<PixelMap> Picture::GetMainPixel()
{
    return mainPixelMap_;
}

void Picture::SetMainPixel(std::shared_ptr<PixelMap> PixelMap)
{
    mainPixelMap_ = PixelMap;
}

static int32_t GetHdrAllocFormat(PixelFormat pixelFormat)
{
    int32_t hdrAllocFormat = HDR_ALLOC_FORMAT_INVALID;
    switch (pixelFormat) {
        case PixelFormat::RGBA_1010102:
            hdrAllocFormat = GRAPHIC_PIXEL_FMT_RGBA_1010102;
            break;
        case PixelFormat::YCRCB_P010:
            hdrAllocFormat = GRAPHIC_PIXEL_FMT_YCRCB_P010;
            break;
        case PixelFormat::YCBCR_P010:
            hdrAllocFormat = GRAPHIC_PIXEL_FMT_YCBCR_P010;
            break;
        default:
            IMAGE_LOGW("%{public}s no corresponding hdrAllocFormat for format: %{public}d", __func__, pixelFormat);
            break;
    }
    IMAGE_LOGD("%{public}s use hdrAllocFormat: %{public}d for format: %{public}d",
        __func__, hdrAllocFormat, pixelFormat);
    return hdrAllocFormat;
}

static void ConvertGainmapHdrMetadata(sptr<SurfaceBuffer> &gainmapSptr, bool convertToHDI)
{
    std::vector<uint8_t> gainmapDynamicMetadata;
    if (!VpeUtils::GetSbDynamicMetadata(gainmapSptr, gainmapDynamicMetadata)) {
        IMAGE_LOGE("%{public}s get gainmap dynamic metadata failed", __func__);
        return;
    }
    CHECK_ERROR_RETURN_LOG(gainmapDynamicMetadata.size() != sizeof(HDRVividExtendMetadata),
        "%{public}s invalid gainmap dynamic metadata size: %{public}zu", __func__, gainmapDynamicMetadata.size());

    // HDRVividExtendMetadata embeds std::vector members, so the metadata bytes must never be copied into a
    // live object: resetting those vectors afterwards would release pointers taken from the incoming bytes.
    // Only the scalars that have to be fixed are located through a live object and written in the buffer.
    const HDRVividExtendMetadata layout = {};
    const uint8_t *layoutBase = reinterpret_cast<const uint8_t *>(&layout);
    const size_t useBaseColorFlagOffset =
        static_cast<size_t>(reinterpret_cast<const uint8_t *>(&layout.metaISO.useBaseColorFlag) - layoutBase);
    const size_t combineColorPrimaryOffset =
        static_cast<size_t>(reinterpret_cast<const uint8_t *>(&layout.gainmapColorMeta.combineColorPrimary) -
        layoutBase);
    const size_t alternateColorPrimaryOffset =
        static_cast<size_t>(reinterpret_cast<const uint8_t *>(&layout.gainmapColorMeta.alternateColorPrimary) -
        layoutBase);
    const size_t baseColorPrimaryOffset =
        static_cast<size_t>(reinterpret_cast<const uint8_t *>(&layout.baseColorMeta.baseColorPrimary) - layoutBase);

    IMAGE_LOGI("%{public}s need to fix gainmap dynamic metadata from camera", __func__);
    const uint8_t useBaseColorFlag = gainmapDynamicMetadata[useBaseColorFlagOffset];
    const uint16_t srcCombineColorPrimary = gainmapDynamicMetadata[combineColorPrimaryOffset];
    uint16_t combineColorPrimary = 0;
    if (convertToHDI) {
        combineColorPrimary = ColorUtils::ConvertCicpToCMColor(srcCombineColorPrimary);
    } else {
        combineColorPrimary = ColorUtils::ConvertCMColorToCicp(srcCombineColorPrimary);
    }
    // The fixed fields are unsigned char in the local layout, keep the same narrowing as before.
    const uint8_t convertedColorPrimary = static_cast<uint8_t>(combineColorPrimary);
    if (useBaseColorFlag != 0) {
        gainmapDynamicMetadata[baseColorPrimaryOffset] = convertedColorPrimary;
        gainmapDynamicMetadata[combineColorPrimaryOffset] = convertedColorPrimary;
    } else {
        gainmapDynamicMetadata[combineColorPrimaryOffset] = convertedColorPrimary;
        gainmapDynamicMetadata[alternateColorPrimaryOffset] = convertedColorPrimary;
    }
    if (!VpeUtils::SetSbDynamicMetadata(gainmapSptr, gainmapDynamicMetadata)) {
        IMAGE_LOGE("%{public}s set gainmap dynamic metadata failed", __func__);
    }
}

static void TryFixGainmapHdrMetadata(sptr<SurfaceBuffer> &gainmapSptr)
{
    std::vector<uint8_t> gainmapDynamicMetadata;
    VpeUtils::GetSbDynamicMetadata(gainmapSptr, gainmapDynamicMetadata);
    CHECK_ERROR_RETURN_LOG(gainmapDynamicMetadata.size() != sizeof(ISOMetadata),
        "%{public}s no need to fix gainmap dynamic metadata, size: %{public}zu", __func__,
        gainmapDynamicMetadata.size());

    HDRVividExtendMetadata extendMetadata = {};
    int32_t memCpyRes = memcpy_s(&extendMetadata.metaISO, sizeof(ISOMetadata),
        gainmapDynamicMetadata.data(), gainmapDynamicMetadata.size());
    CHECK_ERROR_RETURN_LOG(memCpyRes != EOK,
        "%{public}s memcpy_s ISOMetadata fail, error: %{public}d", __func__, memCpyRes);
    if (extendMetadata.metaISO.useBaseColorFlag != 0) {
        extendMetadata.baseColorMeta.baseColorPrimary = COLORPRIMARIES_SRGB;
        extendMetadata.gainmapColorMeta.combineColorPrimary = COLORPRIMARIES_SRGB;
    } else {
        extendMetadata.gainmapColorMeta.combineColorPrimary = COLORPRIMARIES_BT2020;
        extendMetadata.gainmapColorMeta.alternateColorPrimary = COLORPRIMARIES_BT2020;
    }
    std::vector<uint8_t> extendMetadataVec(sizeof(HDRVividExtendMetadata));
    memCpyRes = memcpy_s(extendMetadataVec.data(), extendMetadataVec.size(),
        &extendMetadata, sizeof(HDRVividExtendMetadata));
    CHECK_ERROR_RETURN_LOG(memCpyRes != EOK,
        "%{public}s memcpy_s HDRVividExtendMetadata fail, error: %{public}d", __func__, memCpyRes);
    VpeUtils::SetSbDynamicMetadata(gainmapSptr, extendMetadataVec);
}

sptr<SurfaceBuffer> CreateGainmapByHdrAndSdr(
    std::shared_ptr<PixelMap> &hdrPixelMap, std::shared_ptr<PixelMap> &sdrPixelMap, GainmapParams params)
{
    sptr<SurfaceBuffer> gainmapSptr = SurfaceBuffer::Create();
    ImageInfo imageInfo;
    sdrPixelMap->GetImageInfo(imageInfo);
    int halfSizeDenominator = 2;
    if (params.isFullSizeGainmap) {
        halfSizeDenominator = 1;
    }
    BufferRequestConfig requestConfig = {
        .width = imageInfo.size.width / halfSizeDenominator,
        .height = imageInfo.size.height / halfSizeDenominator,
        .strideAlignment = imageInfo.size.width / halfSizeDenominator,
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError error = gainmapSptr->Alloc(requestConfig);
    CHECK_ERROR_RETURN_RET_LOG(error != GSERROR_OK, nullptr,
        "HDR-IMAGE SurfaceBuffer Alloc failed, error : %{public}s", GSErrorStr(error).c_str());
    sptr<SurfaceBuffer> hdrSptr(reinterpret_cast<SurfaceBuffer*>(hdrPixelMap->GetFd()));
    VpeUtils::SetSbMetadataType(hdrSptr, CM_IMAGE_HDR_VIVID_SINGLE);
    MetadataHelper::SetColorSpaceInfo(hdrSptr, HDR_CAPTURE_HDR_COLORSPACE);
    sptr<SurfaceBuffer> sdrSptr(reinterpret_cast<SurfaceBuffer*>(sdrPixelMap->GetFd()));
    VpeUtils::SetSbMetadataType(sdrSptr, CM_IMAGE_HDR_VIVID_DUAL);
    CM_ColorSpaceInfo sdrColorSpace = HDR_CAPTURE_SDR_P3_COLORSPACE;
#ifdef IMAGE_COLORSPACE_FLAG
    if (sdrPixelMap->InnerGetGrColorSpace().GetColorSpaceName() == OHOS::ColorManager::ColorSpaceName::SRGB) {
        sdrColorSpace = HDR_CAPTURE_SDR_SRGB_COLORSPACE;
    }
#endif
    MetadataHelper::SetColorSpaceInfo(sdrSptr, sdrColorSpace);
    VpeSurfaceBuffers buffers = {
        .sdr = sdrSptr,
        .gainmap = gainmapSptr,
        .hdr = hdrSptr,
    };
    ImageUtils::DumpHdrBufferEnabled(buffers.sdr, "Calgainmap-sdr");
    ImageUtils::DumpHdrBufferEnabled(buffers.hdr, "Calgainmap-hdr");
    int32_t res = VpeUtils().ColorSpaceCalGainmap(buffers);
    CHECK_ERROR_RETURN_RET_LOG(res != VPE_ERROR_OK, nullptr, "HDR-IMAGE CalGainmap failed, res: %{public}d", res);
    ImageUtils::DumpHdrBufferEnabled(buffers.gainmap, "Calgainmap-gainmap");
    ImageUtils::DumpHdrExtendMetadataEnabled(buffers.gainmap, "Calgainmap-ExtendMetadata-gainmap");
    ImageUtils::DumpSurfaceBufferAllKeysEnabled(buffers.gainmap, "Calgainmap-AllKeys-gainmap");
    return gainmapSptr;
}

std::unique_ptr<Picture> Picture::CreatePictureByHdrAndSdrPixelMap(std::shared_ptr<PixelMap> &hdrPixelMap,
    std::shared_ptr<PixelMap> &sdrPixelMap)
{
    GainmapParams params;
    return CreatePictureByHdrAndSdrPixelMap(hdrPixelMap, sdrPixelMap, params);
}
 
std::unique_ptr<Picture> Picture::CreatePictureByHdrAndSdrPixelMap(std::shared_ptr<PixelMap> &hdrPixelMap,
    std::shared_ptr<PixelMap> &sdrPixelMap, GainmapParams params)
{
    bool cond = hdrPixelMap == nullptr || sdrPixelMap == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "HDR-IMAGE do calgainmap input null error");
    cond = (hdrPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC) ||
           (sdrPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC);
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "HDR-IMAGE calgainmap input AllocatorType type error");
    std::unique_ptr<Picture> dstPicture = Create(sdrPixelMap);
    sptr<SurfaceBuffer> gainmapSptr = CreateGainmapByHdrAndSdr(hdrPixelMap, sdrPixelMap, params);
    CHECK_ERROR_RETURN_RET_LOG(gainmapSptr == nullptr, nullptr, "HDR-IMAGE CreateGainmapByHdrAndSdr failed");
    Media::Size size = {gainmapSptr->GetWidth(), gainmapSptr->GetHeight()};
    std::unique_ptr<AuxiliaryPicture> gainmap = AuxiliaryPicture::Create(gainmapSptr,
        AuxiliaryPictureType::GAINMAP, size);
    cond = dstPicture == nullptr || gainmap == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "HDR-IMAGE calgainmap install output error");
    std::shared_ptr<AuxiliaryPicture> gainmapPtr = std::move(gainmap);
    dstPicture->SetAuxiliaryPicture(gainmapPtr);
    return dstPicture;
}

static bool DeepCopyMaintenanceData(const std::shared_ptr<Picture> &srcPicture, Picture &dstPicture)
{
    sptr<SurfaceBuffer> srcData = srcPicture->GetMaintenanceData();
    CHECK_ERROR_RETURN_RET(srcData == nullptr, true);
    sptr<SurfaceBuffer> dstData = ImageUtils::DeepCopySurfaceBuffer(srcData);
    CHECK_ERROR_RETURN_RET_LOG(dstData == nullptr, false, "Failed to deep copy maintenance data.");
    return dstPicture.SetMaintenanceData(dstData);
}

static std::shared_ptr<PixelMap> DeepCopyPixelMap(const std::shared_ptr<PixelMap> &srcPixelMap)
{
    CHECK_ERROR_RETURN_RET_LOG(srcPixelMap == nullptr, nullptr, "DeepCopyPixelMap srcPixelMap is nullptr.");
    int32_t errorCode = SUCCESS;
    std::unique_ptr<PixelMap> tmpPixelMap = srcPixelMap->clone(errorCode);
    CHECK_ERROR_RETURN_RET_LOG((errorCode != SUCCESS || tmpPixelMap == nullptr), nullptr,
        "DeepCopyPixelMap srcPixelMap->clone fail.");
    if (srcPixelMap->GetAllocatorType() == AllocatorType::DMA_ALLOC &&
        tmpPixelMap->GetAllocatorType() == AllocatorType::DMA_ALLOC) {
        sptr<SurfaceBuffer> sourceSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(srcPixelMap->GetFd()));
        sptr<SurfaceBuffer> dstSurfaceBuffer(reinterpret_cast<SurfaceBuffer*>(tmpPixelMap->GetFd()));
        VpeUtils::CopySurfaceBufferInfo(sourceSurfaceBuffer, dstSurfaceBuffer);
        PixelFormat format = SbFormat2PixelFormat(sourceSurfaceBuffer->GetFormat());
        if (IsYuvFormat(format)) {
            ImageUtils::SetYuvDataInfo(tmpPixelMap, sourceSurfaceBuffer);
        }
    }
    std::shared_ptr<PixelMap> dstPixelMap = std::move(tmpPixelMap);
#ifdef IMAGE_COLORSPACE_FLAG
    ColorManager::ColorSpace colorSpace = srcPixelMap->InnerGetGrColorSpace();
    dstPixelMap->InnerSetColorSpace(colorSpace);
#endif
    return dstPixelMap;
}
 
static void CopyAuxXmpMetadata(const std::shared_ptr<AuxiliaryPicture> &srcAuxPic,
    const std::shared_ptr<AuxiliaryPicture> &dstAuxPic)
{
    auto srcXmpMetadata = srcAuxPic->GetMetadata(MetadataType::XMP);
    CHECK_ERROR_RETURN(srcXmpMetadata == nullptr);
    auto dstXmpMetadata = srcXmpMetadata->CloneMetadata();
    CHECK_ERROR_RETURN_LOG(dstXmpMetadata == nullptr,
        "CopyAuxXmpMetadata: clone XMP metadata failed.");
    dstAuxPic->SetMetadata(MetadataType::XMP, dstXmpMetadata);
    IMAGE_LOGI("Deepcopy XMP metadata on AuxiliaryPicture: %{public}d.", dstAuxPic->GetType());
}

static int32_t DeepCopyAuxiliaryPictures(std::shared_ptr<Picture> &srcPicture, std::unique_ptr<Picture> &dstPicture,
    std::vector<AuxiliaryPictureType> &srcAuxiliaryPictures, std::vector<AuxiliaryPictureType> &dstAuxiliaryPictures)
{
    for (uint32_t i = 0; i < srcAuxiliaryPictures.size(); i++) {
        std::shared_ptr<AuxiliaryPicture> srcAuxPic = srcPicture->GetAuxiliaryPicture(srcAuxiliaryPictures[i]);
        CHECK_ERROR_RETURN_RET_LOG(srcAuxPic == nullptr, ERR_MEDIA_INVALID_VALUE,
            "Don't have AuxiliaryPicture: %{public}d", srcAuxiliaryPictures[i]);
        std::shared_ptr<PixelMap> tmpAuxPixelMap = srcAuxPic->GetContentPixel();
        CHECK_ERROR_RETURN_RET_LOG(tmpAuxPixelMap == nullptr, ERR_MEDIA_INVALID_VALUE,
            "Fail to get tmpAuxPixelMap: %{public}d", srcAuxiliaryPictures[i]);
        std::shared_ptr<PixelMap> auxPixelMap = DeepCopyPixelMap(tmpAuxPixelMap);
        CHECK_ERROR_RETURN_RET_LOG(auxPixelMap == nullptr, ERR_MEDIA_INVALID_VALUE,
            "Fail to copy AuxiliaryPicture PixelMap: %{public}d.", srcAuxiliaryPictures[i]);
        Size size = {auxPixelMap->GetWidth(), auxPixelMap->GetHeight()};
        IMAGE_LOGI("Deepcopy AuxiliaryPicture: %{public}d to %{public}d, size: %{public}dx%{public}d",
            srcAuxiliaryPictures[i], dstAuxiliaryPictures[i], size.width, size.height);
        std::unique_ptr<AuxiliaryPicture> uniPtr =
            AuxiliaryPicture::Create(auxPixelMap, dstAuxiliaryPictures[i], size);
        std::shared_ptr<Media::AuxiliaryPicture> auxPtr = std::move(uniPtr);
        bool isFragmentMap = srcAuxiliaryPictures[i] == AuxiliaryPictureType::FRAGMENT_MAP &&
            dstAuxiliaryPictures[i] == AuxiliaryPictureType::FRAGMENT_MAP;
        if (isFragmentMap) {
                auto fragmentMetadata = srcPicture->GetMetadata(MetadataType::FRAGMENT);
                auxPtr->SetMetadata(MetadataType::FRAGMENT, fragmentMetadata);
        }
        CopyAuxXmpMetadata(srcAuxPic, auxPtr);
        auxPtr->SetAuxiliaryPictureInfo(srcAuxPic->GetAuxiliaryPictureInfo());
        auxPtr->SetType(dstAuxiliaryPictures[i]);
        dstPicture->SetAuxiliaryPicture(auxPtr);
    }
    return SUCCESS;
}
 
static bool isSupportedMetadataCopy(MetadataType srcMetadataType, MetadataType dstMetadataType)
{
    bool isCloneCopy = srcMetadataType == MetadataType::EXIF || srcMetadataType == MetadataType::FRAGMENT ||
        srcMetadataType == MetadataType::GIF || srcMetadataType == MetadataType::JFIF ||
        srcMetadataType == MetadataType::XMP;
    CHECK_ERROR_RETURN_RET(isCloneCopy, dstMetadataType == srcMetadataType);
    return ImageUtils::isBlobMetadataType(srcMetadataType) && ImageUtils::isBlobMetadataType(dstMetadataType);
}
 
static int32_t DeepCopyMetadatas(std::shared_ptr<Picture> &srcPicture, std::unique_ptr<Picture> &dstPicture,
    std::vector<MetadataType> &srcMetadatas, std::vector<MetadataType> &dstMetadatas)
{
    for (uint32_t i = 0; i < srcMetadatas.size(); i++) {
        auto metadata = srcPicture->GetMetadata(srcMetadatas[i]);
        CHECK_ERROR_RETURN_RET_LOG(metadata == nullptr, ERR_MEDIA_INVALID_VALUE,
            "Don't have Metadata: %{public}d.", srcMetadatas[i]);
 
        CHECK_ERROR_RETURN_RET_LOG(!isSupportedMetadataCopy(srcMetadatas[i], dstMetadatas[i]), ERR_MEDIA_INVALID_VALUE,
            "Can not copy Metadata: %{public}d to %{public}d.", srcMetadatas[i], dstMetadatas[i]);
        IMAGE_LOGI("copy MetadataType :%{public}d to MetadataType :%{public}d",
            static_cast<uint32_t>(srcMetadatas[i]), static_cast<uint32_t>(dstMetadatas[i]));
        MetadataType type = dstMetadatas[i];
        if (ImageUtils::isBlobMetadataType(type)) {
            auto newBlobMetadata = std::make_shared<BlobMetadata>(type);
            uint32_t size = metadata->GetBlobSize();
            uint8_t *data = metadata->GetBlobPtr();
            CHECK_ERROR_RETURN_RET_LOG((newBlobMetadata->SetBlob(data, size) != SUCCESS ||
                dstPicture->SetMetadata(type, newBlobMetadata) != SUCCESS), ERR_MEDIA_INVALID_VALUE,
                "Failed to set blob to metadata: %{public}d to %{public}d.", srcMetadatas[i], type);
        } else {
            auto newMetadata = metadata->CloneMetadata();
            CHECK_ERROR_RETURN_RET_LOG(dstPicture->SetMetadata(type, newMetadata) != SUCCESS, ERR_MEDIA_INVALID_VALUE,
                "Failed to clone metadata: %{public}d to %{public}d.", srcMetadatas[i], type);
        }
        IMAGE_LOGI("Deepcopy Metadata : %{public}d to %{public}d.", srcMetadatas[i], dstMetadatas[i]);
    }
    return SUCCESS;
}
 
static void FixHdrMetadataWithSrcPicture(std::shared_ptr<Picture> &srcPicture, std::unique_ptr<Picture> &dstPicture)
{
    CHECK_ERROR_RETURN_LOG((srcPicture == nullptr || dstPicture == nullptr),
        "%{public}s picture is nullptr", __func__);
    std::shared_ptr<PixelMap> srcMainPixelMap = srcPicture->GetMainPixel();
    std::shared_ptr<PixelMap> srcGainMap = srcPicture->GetGainmapPixelMap();
    std::shared_ptr<PixelMap> dstMainPixelMap = dstPicture->GetMainPixel();
    std::shared_ptr<PixelMap> dstGainMap = dstPicture->GetGainmapPixelMap();
    CHECK_ERROR_RETURN_LOG((srcMainPixelMap == nullptr || srcGainMap == nullptr || dstMainPixelMap == nullptr ||
        dstGainMap == nullptr), "%{public}s mainPixelMap or gainmapPixelMap or hdrMetadata is nullptr", __func__);
    if (srcMainPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || srcMainPixelMap->GetFd() == nullptr ||
        srcGainMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || srcGainMap->GetFd() == nullptr ||
        dstMainPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || dstMainPixelMap->GetFd() == nullptr ||
        dstGainMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || dstGainMap->GetFd() == nullptr) {
        IMAGE_LOGW("%{public}s mainPixelMap or gainmapPixelMap is not DMA buffer", __func__);
        return;
    }
    sptr<SurfaceBuffer> srcBaseSptr(reinterpret_cast<SurfaceBuffer*>(srcMainPixelMap->GetFd()));
    sptr<SurfaceBuffer> srcGainmapSptr(reinterpret_cast<SurfaceBuffer*>(srcGainMap->GetFd()));
    sptr<SurfaceBuffer> baseSptr(reinterpret_cast<SurfaceBuffer*>(dstMainPixelMap->GetFd()));
    sptr<SurfaceBuffer> gainmapSptr(reinterpret_cast<SurfaceBuffer*>(dstGainMap->GetFd()));
    VpeUtils::CopySurfaceBufferInfo(srcBaseSptr, baseSptr);
    VpeUtils::CopySurfaceBufferInfo(srcGainmapSptr, gainmapSptr);
}
 
// Keeps the previous interface behavior: the maintenance data is not copied.
std::unique_ptr<Picture> Picture::DeepCopy(std::shared_ptr<Picture> srcPicture,
    std::vector<AuxiliaryPictureType> &srcAuxiliaryPictures, std::vector<MetadataType> &srcMetadatas,
    std::vector<AuxiliaryPictureType> &dstAuxiliaryPictures, std::vector<MetadataType> &dstMetadatas,
    AuxiliaryPictureType mainPixelMapKey)
{
    return DeepCopy(srcPicture, srcAuxiliaryPictures, srcMetadatas, dstAuxiliaryPictures, dstMetadatas,
        mainPixelMapKey, false);
}

std::unique_ptr<Picture> Picture::DeepCopy(std::shared_ptr<Picture> srcPicture,
    std::vector<AuxiliaryPictureType> &srcAuxiliaryPictures, std::vector<MetadataType> &srcMetadatas,
    std::vector<AuxiliaryPictureType> &dstAuxiliaryPictures, std::vector<MetadataType> &dstMetadatas,
    AuxiliaryPictureType mainPixelMapKey, bool deepCopyMaintenanceData)
{
    ImageFuncTimer imageFuncTimer(__func__);
    if (srcPicture == nullptr || srcAuxiliaryPictures.size() != dstAuxiliaryPictures.size()
        || srcMetadatas.size() != dstMetadatas.size() || srcPicture->GetMainPixel() == nullptr) {
        IMAGE_LOGE("srcPicture is null or AuxiliaryPictures/Metadatas have different size.");
        return nullptr;
    }
    DumpPictureIfDumpEnabled(*srcPicture.get(), "_before_deepcopy_");
    std::shared_ptr<PixelMap> mainPixelMap;
    if (mainPixelMapKey == AuxiliaryPictureType::NONE) {
        IMAGE_LOGI("DeepCopy without replace mainPixelMap.");
        mainPixelMap = DeepCopyPixelMap(srcPicture->GetMainPixel());
    } else {
        auto mainAuxPic = srcPicture->GetAuxiliaryPicture(mainPixelMapKey);
        CHECK_ERROR_RETURN_RET_LOG(mainAuxPic == nullptr, nullptr,
            "Can not set a null AuxiliaryPicture: %{public}d as mainPixelMap.", mainPixelMapKey);
        std::shared_ptr<PixelMap> newMainPixelMap = mainAuxPic->GetContentPixel();
        CHECK_ERROR_RETURN_RET_LOG(newMainPixelMap == nullptr, nullptr,
            "Failed to get newMainPixelMap: %{public}d.", mainPixelMapKey);
        mainPixelMap = DeepCopyPixelMap(newMainPixelMap);
    }
    CHECK_ERROR_RETURN_RET_LOG(mainPixelMap == nullptr, nullptr, "Failed to deep copy mainPixelMap.");
#ifdef IMAGE_COLORSPACE_FLAG
    ColorManager::ColorSpace colorSpace = srcPicture->GetMainPixel()->InnerGetGrColorSpace();
    mainPixelMap->InnerSetColorSpace(colorSpace);
#endif
    IMAGE_LOGI("DeepCopy : replace mainPixelMap with  AuxiliaryPicture: %{public}d", mainPixelMapKey);
    std::unique_ptr<Picture> dstPicture = std::make_unique<Picture>();
    dstPicture->mainPixelMap_ = std::move(mainPixelMap);
    CHECK_ERROR_RETURN_RET_LOG(dstPicture->mainPixelMap_ == nullptr, nullptr, "Failed to set MainPixelMap.");
    CHECK_ERROR_RETURN_RET(
        DeepCopyAuxiliaryPictures(srcPicture, dstPicture, srcAuxiliaryPictures, dstAuxiliaryPictures) != SUCCESS,
        nullptr);
    CHECK_ERROR_RETURN_RET(DeepCopyMetadatas(srcPicture, dstPicture, srcMetadatas, dstMetadatas) != SUCCESS, nullptr);
    // The maintenance data is an opaque SurfaceBuffer, it is copied into a new SurfaceBuffer so that the copied
    // Picture does not share the buffer with the source Picture.
    CHECK_ERROR_RETURN_RET_LOG(deepCopyMaintenanceData && !DeepCopyMaintenanceData(srcPicture, *dstPicture),
        nullptr, "Failed to deep copy maintenance data.");

    FixHdrMetadataWithSrcPicture(srcPicture, dstPicture);
    DumpPictureIfDumpEnabled(*dstPicture.get(), "_after_deepcopy");
    return dstPicture;
}

static bool ShouldComposeAsCuva(const sptr<SurfaceBuffer> &baseSptr, const sptr<SurfaceBuffer> &gainmapSptr)
{
    std::vector<uint8_t> gainmapDynamicMetadata;
    VpeUtils::GetSbDynamicMetadata(gainmapSptr, gainmapDynamicMetadata);
    CHECK_ERROR_RETURN_RET(gainmapDynamicMetadata.size() != sizeof(HDRVividExtendMetadata), true);
    return false;
}

static std::unique_ptr<PixelMap> ComposeHdrPixelMap(std::shared_ptr<PixelMap> &mainPixelMap,
    sptr<SurfaceBuffer> &baseSptr, sptr<SurfaceBuffer> &gainmapSptr, PixelFormat pixelFormat)
{
    sptr<SurfaceBuffer> hdrSptr = SurfaceBuffer::Create();
    ImageInfo imageInfo;
    mainPixelMap->GetImageInfo(imageInfo);
    if (pixelFormat == PixelFormat::UNKNOWN) {
        IMAGE_LOGI("Using mainPixelMap imageInfo format");
        pixelFormat = ImageUtils::ConvertTo10BitPixelFormat(imageInfo.pixelFormat);
    }

    int32_t hdrAllocFormat = GetHdrAllocFormat(pixelFormat);
    if (hdrAllocFormat == HDR_ALLOC_FORMAT_INVALID) {
        IMAGE_LOGE("%{public}s unsupported pixelFormat: %{public}d", __func__, pixelFormat);
        return nullptr;
    }

    BufferRequestConfig requestConfig = {
        .width = imageInfo.size.width,
        .height = imageInfo.size.height,
        .strideAlignment = imageInfo.size.width,
        .format = hdrAllocFormat,
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };

    GSError error = hdrSptr->Alloc(requestConfig);
    CHECK_ERROR_RETURN_RET_LOG(error != GSERROR_OK, nullptr,
        "HDR SurfaceBuffer Alloc failed, error: %{public}s", GSErrorStr(error).c_str());
    VpeUtils::SetSbMetadataType(hdrSptr, CM_IMAGE_HDR_VIVID_SINGLE);
    VpeUtils::SetSbColorSpaceType(hdrSptr, CM_BT2020_HLG_FULL);

    VpeSurfaceBuffers buffers = {
        .sdr = baseSptr,
        .gainmap = gainmapSptr,
        .hdr = hdrSptr,
    };
    bool isCuva = ShouldComposeAsCuva(baseSptr, gainmapSptr);
    IMAGE_LOGD("HDR-IMAGE Compose image, isCuva: %{public}d", isCuva);
    ImageUtils::DumpHdrBufferEnabled(baseSptr, "Picture-SDR-tobeComposed");
    ImageUtils::DumpHdrBufferEnabled(gainmapSptr, "Picture-GAINMAP-tobeComposed");
    ImageUtils::DumpHdrExtendMetadataEnabled(gainmapSptr, "Picture-GAINMAP-ExtendMetadata-tobeComposed");
    ImageUtils::DumpSurfaceBufferAllKeysEnabled(gainmapSptr, "Picture-GAINMAP-AllKeys-tobeComposed");
    int32_t res = VpeUtils().ColorSpaceConverterComposeImage(buffers, isCuva);
    CHECK_ERROR_RETURN_RET_LOG(res != VPE_ERROR_OK, nullptr, "Compose HDR image failed, res: %{public}d", res);
    ImageUtils::DumpHdrBufferEnabled(hdrSptr, "Picture-HDR-Composed");
    IMAGE_LOGI("ComposeHdrPixelMap %{public}d success", hdrAllocFormat);
    return Picture::SurfaceBuffer2PixelMap(hdrSptr);
}

std::unique_ptr<PixelMap> Picture::GetHdrComposedPixelMap()
{
    return GetHdrComposedPixelMap(PixelFormat::UNKNOWN);
}

std::unique_ptr<PixelMap> Picture::GetHdrComposedPixelMap(PixelFormat pixelFormat)
{
    // Legacy interface without error output: the error code is discarded on purpose.
    uint32_t discardedErrorCode = SUCCESS;
    return GetHdrComposedPixelMap(pixelFormat, discardedErrorCode);
}

std::unique_ptr<PixelMap> Picture::GetHdrComposedPixelMap(PixelFormat pixelFormat, uint32_t &errorCode)
{
    errorCode = SUCCESS;
    ImageTrace imageTrace("Picture::GetHdrComposedPixelMap pixelFormat is %d", pixelFormat);
    std::shared_ptr<PixelMap> gainmap = GetGainmapPixelMap();
    bool cond = mainPixelMap_ == nullptr || gainmap == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "picture mainPixelMap_ or gainmap is empty.");
    cond = mainPixelMap_->GetAllocatorType() != AllocatorType::DMA_ALLOC || mainPixelMap_->GetFd() == nullptr ||
           gainmap->GetAllocatorType() != AllocatorType::DMA_ALLOC || gainmap->GetFd() == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "Unsupport HDR compose, only support the DMA allocation.");
#if defined(IS_EMULATOR)
    // HDR compose depends on VPE, which is not supported on emulator.
    errorCode = ERR_IMAGE_EMULATOR_UNSUPPORT;
    IMAGE_LOGE("GetHdrComposedPixelMap is unsupported on emulator.");
    return nullptr;
#endif
    sptr<SurfaceBuffer> baseSptr(reinterpret_cast<SurfaceBuffer*>(mainPixelMap_->GetFd()));
    VpeUtils::SetSbMetadataType(baseSptr, CM_IMAGE_HDR_VIVID_DUAL);
    sptr<SurfaceBuffer> gainmapSptr(reinterpret_cast<SurfaceBuffer*>(gainmap->GetFd()));
    VpeUtils::SetSbMetadataType(gainmapSptr, CM_METADATA_NONE);
    TryFixGainmapHdrMetadata(gainmapSptr);

    if (GetMaintenanceData()) {
        auto exifMetadata = GetExifMetadata();
        if (exifMetadata) {
            XmageCoordinateMetadata coordMetadata = {};
            if (exifMetadata->ExtractXmageCoordinates(coordMetadata)) {
                std::vector<uint8_t> metaDataVec(sizeof(XmageCoordinateMetadata));
                int32_t memCpyRes = memcpy_s(metaDataVec.data(), metaDataVec.size(),
                    &coordMetadata, sizeof(XmageCoordinateMetadata));
                CHECK_ERROR_RETURN_RET_LOG(memCpyRes != EOK, nullptr, "copy xmage coordinate metadata failed");
                bool setMetaRes = VpeUtils::SetSbStaticMetadata(gainmapSptr, metaDataVec);
                CHECK_ERROR_RETURN_RET_LOG(!setMetaRes, nullptr, "Set xmage coordinate metadata failed");
            }
        }
        ConvertGainmapHdrMetadata(gainmapSptr, true);
    }
    auto hdrPixelMap = ComposeHdrPixelMap(mainPixelMap_, baseSptr, gainmapSptr, pixelFormat);
    SetImageInfoToHdr(mainPixelMap_, hdrPixelMap);

    if (GetMaintenanceData()) {
        ConvertGainmapHdrMetadata(gainmapSptr, false);
    }
    return hdrPixelMap;
}

std::shared_ptr<PixelMap> Picture::GetAuxPicturePixelMap(const AuxiliaryPictureType &type)
{
    CHECK_ERROR_RETURN_RET_LOG(!HasAuxiliaryPicture(type), nullptr,
        "%{public}s AuxiliaryPicture(type: %{public}d) not found in picture", __func__, static_cast<int32_t>(type));
    auto auxiliaryPicture = GetAuxiliaryPicture(type);
    CHECK_ERROR_RETURN_RET_LOG(auxiliaryPicture == nullptr, nullptr,
        "%{public}s Failed to GetAuxiliaryPicture: %{public}d", __func__, static_cast<int32_t>(type));
    return auxiliaryPicture->GetContentPixel();
}

std::shared_ptr<PixelMap> Picture::GetGainmapPixelMap()
{
    return GetAuxPicturePixelMap(AuxiliaryPictureType::GAINMAP);
}

void Picture::SetAuxPicturePixelMap(const AuxiliaryPictureType &type, std::shared_ptr<PixelMap> &pixelMap)
{
    CHECK_ERROR_RETURN_LOG(pixelMap == nullptr, "%{public}s set null auxiliary picture pixelmap", __func__);

    std::shared_ptr<AuxiliaryPicture> auxPicture = AuxiliaryPicture::Create(pixelMap, type);
    CHECK_ERROR_RETURN_LOG(auxPicture == nullptr || auxPicture->GetContentPixel() == nullptr,
        "%{public}s Failed to create auxiliary picture.", __func__);
    SetAuxiliaryPicture(auxPicture);
    IMAGE_LOGD("%{public}s Set auxiliary picture(type:%{public}d) pixelMap success.",
        __func__, static_cast<int32_t>(type));
}

std::shared_ptr<AuxiliaryPicture> Picture::GetAuxiliaryPicture(AuxiliaryPictureType type)
{
    auto iter = auxiliaryPictures_.find(type);
    if (iter == auxiliaryPictures_.end()) {
        return nullptr;
    }
    return iter->second;
}

void Picture::SetAuxiliaryPicture(std::shared_ptr<AuxiliaryPicture> &picture)
{
    if (picture == nullptr) {
        IMAGE_LOGE("Auxiliary picture is nullptr.");
        return;
    }
    CHECK_ERROR_RETURN_LOG(auxiliaryPictures_.size() >= MAX_AUXILIARY_PICTURE_COUNT,
        "The size of auxiliary picture exceeds the maximum limit %{public}llu.",
        static_cast<unsigned long long>(MAX_AUXILIARY_PICTURE_COUNT));
    AuxiliaryPictureType type = picture->GetType();
    auxiliaryPictures_[type] = picture;
}

bool Picture::HasAuxiliaryPicture(AuxiliaryPictureType type)
{
    auto item = auxiliaryPictures_.find(type);
    return item != auxiliaryPictures_.end() && item->second != nullptr;
}

void Picture::DropAuxiliaryPicture(AuxiliaryPictureType type)
{
    auto it = auxiliaryPictures_.find(type);
    if (it == auxiliaryPictures_.end()) {
        IMAGE_LOGE("%{public}s Failed to drop auxiliary picture, because type: %{public}d is not found.",
            __func__, static_cast<int32_t>(type));
        return;
    }

    auxiliaryPictures_.erase(it);
    if (type == AuxiliaryPictureType::THUMBNAIL) {
        std::shared_ptr<ExifMetadata> exifMetadata = GetExifMetadata();
        if (exifMetadata != nullptr) {
            exifMetadata->DropThumbnail();
        }
    }
}

uint32_t Picture::GetAuxiliaryPictureCount()
{
    return auxiliaryPictures_.size();
}
 
std::vector<AuxiliaryPictureType> Picture::GetAuxiliaryPictureTypes()
{
    std::vector<AuxiliaryPictureType> auxiliaryPictureTypes;
    for (auto const& item : auxiliaryPictures_) {
        if (item.second != nullptr) {
            auxiliaryPictureTypes.push_back(item.first);
        }
    }
    return auxiliaryPictureTypes;
}

bool Picture::MarshalMetadata(Parcel &data) const
{
    CHECK_ERROR_RETURN_RET_LOG(!data.WriteBool(maintenanceData_ != nullptr), false,
        "Failed to write maintenance data existence value.");

    CHECK_ERROR_RETURN_RET_LOG((maintenanceData_ != nullptr &&
        (maintenanceData_->WriteToMessageParcel(reinterpret_cast<MessageParcel&>(data)) != GSError::GSERROR_OK)),
        false, "Failed to write maintenance data content.");

    if (metadatas_.size() > MAX_PICTURE_META_TYPE_COUNT) {
        IMAGE_LOGE("The number of metadatas exceeds the maximum limit.");
        return false;
    }
    CHECK_ERROR_RETURN_RET_LOG(!data.WriteUint64(static_cast<uint64_t>(metadatas_.size())), false,
        "Failed to marshal metadata: %{public}llu.", static_cast<unsigned long long>(metadatas_.size()));

    for (const auto &[type, metadata] : metadatas_) {
        int32_t typeInt32 = static_cast<int32_t>(type);
        if (metadata == nullptr) {
            IMAGE_LOGE("Metadata %{public}d is nullptr.", typeInt32);
            return false;
        }
        CHECK_ERROR_RETURN_RET_LOG(!(data.WriteInt32(typeInt32) && metadata->Marshalling(data)), false,
            "Failed to marshal metadata: %{public}d.", typeInt32);
    }

    return true;
}

bool Picture::Marshalling(Parcel &data) const
{
    CHECK_ERROR_RETURN_RET_LOG(!mainPixelMap_, false, "Main PixelMap is null.");
    bool cond = !mainPixelMap_->Marshalling(data);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to marshal main PixelMap.");

    size_t numAuxiliaryPictures = auxiliaryPictures_.size();
    cond = numAuxiliaryPictures > MAX_AUXILIARY_PICTURE_COUNT;
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = !data.WriteUint64(numAuxiliaryPictures);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to write number of auxiliary pictures.");

    for (const auto &auxiliaryPicture : auxiliaryPictures_) {
        AuxiliaryPictureType type =  auxiliaryPicture.first;
        cond = !data.WriteInt32(static_cast<int32_t>(type));
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to write auxiliary picture type.");
        cond = !auxiliaryPicture.second || !auxiliaryPicture.second->Marshalling(data);
        CHECK_ERROR_RETURN_RET_LOG(cond, false,
            "Failed to marshal auxiliary picture of type %{public}d.", static_cast<int>(type));
    }
    cond = !MarshalMetadata(data);
    CHECK_ERROR_RETURN_RET(cond, false);
    return true;
}

Picture *Picture::Unmarshalling(Parcel &data)
{
    PICTURE_ERR error;
    Picture* dstPicture = Picture::Unmarshalling(data, error);
    CHECK_ERROR_RETURN_RET_LOG(dstPicture == nullptr || error.errorCode != SUCCESS, dstPicture,
        "unmarshalling failed errorCode:%{public}d, errorInfo:%{public}s",
        error.errorCode, error.errorInfo.c_str());
    return dstPicture;
}

bool Picture::UnmarshalMetadata(Parcel &parcel, Picture &picture, PICTURE_ERR &error)
{
    bool hasMaintenanceData = false;
    bool cond = !parcel.ReadBool(hasMaintenanceData);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to read hasMaintenanceData from parcel.");
    if (hasMaintenanceData) {
        sptr<SurfaceBuffer> surfaceBuffer = SurfaceBuffer::Create();
        CHECK_ERROR_RETURN_RET_LOG(surfaceBuffer == nullptr, false, "SurfaceBuffer failed to be created.");
        CHECK_ERROR_RETURN_RET_LOG(
            surfaceBuffer->ReadFromMessageParcel(reinterpret_cast<MessageParcel &>(parcel)) != GSError::GSERROR_OK,
            false, "Failed to unmarshal maintenance data");
        picture.maintenanceData_ = surfaceBuffer;
    }

    uint64_t size = 0;
    cond = !parcel.ReadUint64(size);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to read metadata size from parcel.");
    if (size > MAX_PICTURE_META_TYPE_COUNT) {
        return false;
    }
    for (size_t i = 0; i < size; ++i) {
        int32_t typeValue = 0;
        cond = !parcel.ReadInt32(typeValue);
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "Failed to read metadata type from parcel.");
        MetadataType type = static_cast<MetadataType>(typeValue);
        std::shared_ptr<ImageMetadata> imagedataPtr(nullptr);
        if (type == MetadataType::EXIF) {
            imagedataPtr.reset(ExifMetadata::Unmarshalling(parcel));
        } else if (type == MetadataType::GIF) {
            imagedataPtr.reset(GifMetadata::Unmarshalling(parcel));
        } else if (ImageUtils::isBlobMetadataType(type)) {
            imagedataPtr.reset(BlobMetadata::Unmarshalling(parcel));
        } else if (type == MetadataType::XMP) {
            imagedataPtr.reset(XMPMetadata::Unmarshalling(parcel));
        } else if (type == MetadataType::HEIFS) {
            imagedataPtr.reset(HeifsMetadata::Unmarshalling(parcel));
        } else if (type == MetadataType::AVIS) {
            imagedataPtr.reset(AvisMetadata::Unmarshalling(parcel));
        } else if (type == MetadataType::JFIF) {
            imagedataPtr.reset(JfifMetadata::Unmarshalling(parcel));
        } else {
            IMAGE_LOGE("Unsupported metadata type: %{public}d in picture", static_cast<int32_t>(type));
        }
        if (imagedataPtr == nullptr) {
            return false;
        }
        CHECK_ERROR_RETURN_RET_LOG(picture.SetMetadata(type, imagedataPtr) != SUCCESS, false,
            "SetMetadata %{public}d in picture failed", static_cast<int32_t>(type));
    }
    return true;
}

Picture *Picture::Unmarshalling(Parcel &parcel, PICTURE_ERR &error)
{
    std::unique_ptr<Picture> picture = std::make_unique<Picture>();
    std::shared_ptr<PixelMap> pixelmapPtr(PixelMap::Unmarshalling(parcel));

    CHECK_ERROR_RETURN_RET_LOG(!pixelmapPtr, nullptr, "Failed to unmarshal main PixelMap.");
    picture->SetMainPixel(pixelmapPtr);
    uint64_t totalBytes = static_cast<uint64_t>(pixelmapPtr->GetAllocationByteCount());
    CHECK_ERROR_RETURN_RET_LOG(totalBytes > MAX_UNMARSHALLING_TOTAL_BYTES, nullptr,
        "Total pixelmap bytes exceed budget: %{public}llu", static_cast<unsigned long long>(totalBytes));
    uint64_t numAuxiliaryPictures = 0;
    bool cond = !parcel.ReadUint64(numAuxiliaryPictures);
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "Failed to read numAuxiliaryPictures from parcel.");
    CHECK_ERROR_RETURN_RET(numAuxiliaryPictures > MAX_AUXILIARY_PICTURE_COUNT, nullptr);

    for (size_t i = NUM_0; i < numAuxiliaryPictures; ++i) {
        int32_t type = 0;
        cond = !parcel.ReadInt32(type);
        CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "Failed to read auxiliary picture type from parcel.");
        std::shared_ptr<AuxiliaryPicture> auxPtr(AuxiliaryPicture::Unmarshalling(parcel));
        CHECK_ERROR_RETURN_RET_LOG(!auxPtr, nullptr, "Failed to unmarshal auxiliary picture of type %d.", type);
        auto auxContent = auxPtr->GetContentPixel();
        if (auxContent != nullptr) {
            totalBytes += static_cast<uint64_t>(auxContent->GetAllocationByteCount());
        }
        cond = totalBytes > MAX_UNMARSHALLING_TOTAL_BYTES;
        CHECK_ERROR_RETURN_RET_LOG(cond, nullptr,
            "Total pixelmap bytes exceed budget: %{public}llu", static_cast<unsigned long long>(totalBytes));
        picture->SetAuxiliaryPicture(auxPtr);
    }
    CHECK_ERROR_RETURN_RET_LOG(!UnmarshalMetadata(parcel, *picture, error), nullptr, "Failed to unmarshal metadata.");
    return picture.release();
}

uint32_t Picture::CreateExifMetadata()
{
    if (GetExifMetadata() != nullptr) {
        IMAGE_LOGE("exifMetadata is already created");
        return SUCCESS;
    }
    auto exifMetadata = std::make_shared<OHOS::Media::ExifMetadata>();
    CHECK_ERROR_RETURN_RET_LOG(exifMetadata == nullptr, ERR_IMAGE_MALLOC_ABNORMAL,
        "Failed to create ExifMetadata object");

    CHECK_ERROR_RETURN_RET_LOG(!exifMetadata->CreateExifdata(), ERR_IMAGE_INVALID_PARAMETER,
        "Failed to create exif metadata data");
    return SetExifMetadata(exifMetadata);
}

uint32_t Picture::SetExifMetadata(sptr<SurfaceBuffer> &surfaceBuffer)
{
    if (surfaceBuffer == nullptr) {
        return ERR_IMAGE_INVALID_PARAMETER;
    }

    auto extraData = surfaceBuffer->GetExtraData();
    CHECK_ERROR_RETURN_RET(extraData == nullptr, ERR_IMAGE_INVALID_PARAMETER);

    int32_t size = NUM_0;
    GSError ret = extraData->ExtraGet(EXIF_DATA_SIZE_TAG, size);
    CHECK_ERROR_RETURN_RET_LOG(ret != GSError::GSERROR_OK, ERR_IMAGE_SOURCE_DATA, "Failed to get exif data.");
    bool cond = size <= 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "Invalid buffer size: %d.", size);

    cond = static_cast<uint32_t>(size) > surfaceBuffer->GetSize();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
                               "The size of exif metadata exceeds the buffer size.");

    size_t tiffHeaderPos = TiffParser::FindTiffPos(reinterpret_cast<const byte *>(surfaceBuffer->GetVirAddr()), size);
    cond = tiffHeaderPos == std::numeric_limits<size_t>::max();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_SOURCE_DATA, "Input image stream is not tiff type.");

    cond = tiffHeaderPos > surfaceBuffer->GetSize();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
                               "The size of exif metadata exceeds the buffer size.");

    cond = static_cast<uint32_t>(size) < tiffHeaderPos;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
                               "Tiff header position exceeds the size of exif metadata.");

    cond = static_cast<uint32_t>(size) - tiffHeaderPos > MAX_EXIFMETADATA_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
                               "Failed to set exif metadata,"
                               "the size of exif metadata exceeds the maximum limit %{public}llu.",
                               static_cast<unsigned long long>(MAX_EXIFMETADATA_SIZE));
    ExifData *exifData;
    TiffParser::Decode(static_cast<const unsigned char *>(surfaceBuffer->GetVirAddr()) + tiffHeaderPos,
        size - tiffHeaderPos, &exifData);
    cond = exifData == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_EXIF_DECODE_FAILED, "Failed to decode EXIF data from image stream.");

    auto exifMetadata = std::make_shared<OHOS::Media::ExifMetadata>(exifData);
    return SetExifMetadata(exifMetadata);
}

uint32_t Picture::SetExifMetadata(std::shared_ptr<ExifMetadata> exifMetadata)
{
    return SetMetadata(MetadataType::EXIF, exifMetadata);
}

std::shared_ptr<ExifMetadata> Picture::GetExifMetadata()
{
    auto exifMetadata = GetMetadata(MetadataType::EXIF);
    if (exifMetadata == nullptr) {
        return nullptr;
    }
    return std::reinterpret_pointer_cast<ExifMetadata>(exifMetadata);
}

uint32_t Picture::SetXMPMetadata(sptr<SurfaceBuffer> &surfaceBuffer)
{
    if (surfaceBuffer == nullptr) {
        return ERR_IMAGE_INVALID_PARAMETER;
    }

    auto extraData = surfaceBuffer->GetExtraData();
    CHECK_ERROR_RETURN_RET(extraData == nullptr, ERR_IMAGE_INVALID_PARAMETER);

    int32_t size = NUM_0;
    GSError ret = extraData->ExtraGet(XMP_DATA_SIZE_TAG, size);
    CHECK_ERROR_RETURN_RET_LOG(ret != GSError::GSERROR_OK, ERR_IMAGE_SOURCE_DATA, "Failed to get xmp data.");
    bool cond = size <= 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER, "Invalid xmp buffer size: %{public}d.", size);

    cond = static_cast<uint32_t>(size) > surfaceBuffer->GetSize();
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "The size of xmp metadata exceeds the buffer size.");

    cond = static_cast<uint64_t>(size) > MAX_XMPMETADATA_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "Failed to set xmp metadata, the size exceeds the maximum limit %{public}llu.",
        static_cast<unsigned long long>(MAX_XMPMETADATA_SIZE));

    auto xmpMetadata = std::make_shared<XMPMetadata>();
    const uint8_t *xmpData = static_cast<const uint8_t *>(surfaceBuffer->GetVirAddr());
    cond = xmpData == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_IMAGE_INVALID_PARAMETER,
        "Failed to set xmp metadata, surface buffer vir addr is null.");
    uint32_t result = xmpMetadata->SetBlob(xmpData, static_cast<uint32_t>(size));
    CHECK_ERROR_RETURN_RET_LOG(result != SUCCESS, result, "Failed to parse XMP data from surface buffer.");

    // The surface-buffer XMP describes the depth capture and must be attached to
    // the DEPTH_IMAGE auxiliary picture (encoded as depth-item XMP), not to the
    // main image.
    auto depthAuxPicture = GetAuxiliaryPicture(AuxiliaryPictureType::DEPTH_IMAGE);
    CHECK_ERROR_RETURN_RET_LOG(depthAuxPicture == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "SetXMPMetadata: no DEPTH_IMAGE auxiliary picture, reject surface-buffer XMP");
    IMAGE_LOGI("SetXMPMetadata: attach surface-buffer XMP to DEPTH_IMAGE auxiliary picture");
    depthAuxPicture->SetMetadata(MetadataType::XMP, xmpMetadata);
    return SUCCESS;
}

uint32_t Picture::SetXMPMetadata(std::shared_ptr<XMPMetadata> xmpMetadata)
{
    return SetMetadata(MetadataType::XMP, xmpMetadata);
}

std::shared_ptr<XMPMetadata> Picture::GetXMPMetadata()
{
    auto xmpMetadata = GetMetadata(MetadataType::XMP);
    if (xmpMetadata == nullptr) {
        return nullptr;
    }
    return std::reinterpret_pointer_cast<XMPMetadata>(xmpMetadata);
}

bool Picture::SetMaintenanceData(sptr<SurfaceBuffer> &surfaceBuffer)
{
    if (surfaceBuffer == nullptr) {
        return false;
    }
    maintenanceData_ = surfaceBuffer;
    return true;
}

sptr<SurfaceBuffer> Picture::GetMaintenanceData() const
{
    return maintenanceData_;
}

uint32_t Picture::SetXtStyleMetadata(std::shared_ptr<BlobMetadata> xtStyleMetadata)
{
    return SetMetadata(MetadataType::XTSTYLE, xtStyleMetadata);
}

std::shared_ptr<XtStyleMetadata> Picture::GetXtStyleMetadata()
{
    auto xtStyleMetadata = GetMetadata(MetadataType::XTSTYLE);
    if (xtStyleMetadata == nullptr) {
        return nullptr;
    }
    return std::reinterpret_pointer_cast<XtStyleMetadata>(xtStyleMetadata);
}

uint32_t Picture::SetRfDataBMetadata(std::shared_ptr<BlobMetadata> rfDataBMetadata)
{
    return SetMetadata(MetadataType::RFDATAB, rfDataBMetadata);
}

std::shared_ptr<RfDataBMetadata> Picture::GetRfDataBMetadata()
{
    auto rfDataBMetadata = GetMetadata(MetadataType::RFDATAB);
    if (rfDataBMetadata == nullptr) {
        return nullptr;
    }
    return std::reinterpret_pointer_cast<RfDataBMetadata>(rfDataBMetadata);
}

std::shared_ptr<ImageMetadata> Picture::GetMetadata(MetadataType type)
{
    if (metadatas_.find(type) == metadatas_.end()) {
        IMAGE_LOGD("metadata type(%{public}d) not exist.", static_cast<int32_t>(type));
        return nullptr;
    }
    return metadatas_[type];
}

uint32_t Picture::SetMetadata(MetadataType type, std::shared_ptr<ImageMetadata> pictureMetadata)
{
    if (pictureMetadata == nullptr) {
        IMAGE_LOGE("pictureMetadata is null");
        return ERR_MEDIA_NULL_POINTER;
    }
    if (type != pictureMetadata->GetType()) {
        IMAGE_LOGE("pictureMetadata type dismatch, %{public}d vs %{public}d",
            static_cast<int>(type), static_cast<int>(pictureMetadata->GetType()));
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (!Picture::IsValidPictureMetadataType(type)) {
        IMAGE_LOGE("Unsupported pictureMetadata type: %{public}d", static_cast<int32_t>(type));
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    if (metadatas_.size() >= MAX_PICTURE_META_TYPE_COUNT) {
        IMAGE_LOGE("Failed to set metadata, the size of metadata exceeds the maximum limit %{public}llu.",
            static_cast<unsigned long long>(MAX_PICTURE_META_TYPE_COUNT));
        return ERR_IMAGE_INVALID_PARAMETER;
    }
    metadatas_[type] = pictureMetadata;
    if (type == MetadataType::EXIF && mainPixelMap_ != nullptr) {
        auto exifMetadata = std::reinterpret_pointer_cast<ExifMetadata>(pictureMetadata);
        mainPixelMap_->SetExifMetadata(exifMetadata);
    }
    return SUCCESS;
}

bool Picture::HasMetadata(MetadataType type)
{
    auto item = metadatas_.find(type);
    return item != metadatas_.end() && item->second != nullptr;
}
 
void Picture::DropMetadata(MetadataType type)
{
    auto item = metadatas_.find(type);
    if (item != metadatas_.end()) {
        metadatas_.erase(item);
    } else {
        IMAGE_LOGE("Don't have metadata type: %{public}d. Failed to drop.", static_cast<uint32_t>(type));
    }
}
 
uint32_t Picture::GetMetadataCount()
{
    return metadatas_.size();
}

uint32_t Picture::SetBlobMetadataByType(const std::vector<uint8_t>& metadata, MetadataType type)
{
    std::shared_ptr<BlobMetadata> blobMetadata = std::make_shared<BlobMetadata>(type);
    blobMetadata->SetBlob(metadata.data(), metadata.size());
    return SetMetadata(type, blobMetadata);
}

std::vector<MetadataType> Picture::GetMetadataTypes()
{
    std::vector<MetadataType> metadataTypes;
    for (auto const& item : metadatas_) {
        if (item.second != nullptr) {
            metadataTypes.push_back(item.first);
        }
    }
    return metadataTypes;
}

void Picture::DumpPictureIfDumpEnabled(Picture& picture, std::string dumpType)
{
    CHECK_ERROR_RETURN(!ImageSystemProperties::GetDumpPictureEnabled());
    CHECK_ERROR_RETURN_LOG(picture.GetMainPixel() == nullptr, "DumpPictureIfDumpEnabled mainPixelmap is null");
    ImageUtils::DumpPixelMap(picture.GetMainPixel().get(), dumpType + "_MainPixelmap");
    auto auxTypes = ImageUtils::GetAllAuxiliaryPictureType();
    for (AuxiliaryPictureType auxType : auxTypes) {
        auto auxPicture = picture.GetAuxiliaryPicture(auxType);
        if (auxPicture == nullptr) {
            continue;
        }
        auto pixelMap = auxPicture->GetContentPixel();
        if (pixelMap != nullptr) {
            ImageUtils::DumpPixelMap(pixelMap.get(), dumpType + "_AuxiliaryType", static_cast<uint64_t>(auxType));
        }
    }

    auto metaTypes = ImageUtils::GetAllMetadataType();
    for (MetadataType type : metaTypes) {
        if (ImageUtils::isBlobMetadataType(type)) {
            auto blobMetadata = std::reinterpret_pointer_cast<BlobMetadata>(picture.GetMetadata(type));
            std::string fileSuffix = dumpType + BLOB_METADATA_TAG_MAP.at(type);
            if (blobMetadata != nullptr && blobMetadata->GetBlobPtr() != nullptr) {
                ImageUtils::DumpData(reinterpret_cast<char*>(blobMetadata->GetBlobPtr()),
                    blobMetadata->GetBlobSize(), fileSuffix, static_cast<uint32_t>(blobMetadata->GetBlobSize()));
            }
        }
    }
}

bool Picture::IsValidPictureMetadataType(MetadataType metadataType)
{
    if (metadataType == MetadataType::FRAGMENT) {
        return false;
    }
    return ImageUtils::IsMetadataTypeSupported(metadataType);
}

bool Picture::HdrComposeToMainPixel()
{
    // Legacy interface without error output: the error code is discarded on purpose.
    uint32_t discardedErrorCode = SUCCESS;
    return HdrComposeToMainPixel(discardedErrorCode);
}

bool Picture::HdrComposeToMainPixel(uint32_t &errorCode)
{
    errorCode = SUCCESS;
    CHECK_ERROR_RETURN_RET_LOG(!HasAuxiliaryPicture(AuxiliaryPictureType::GAINMAP), false, "No Gainmap Compose");
    auto pixel = GetHdrComposedPixelMap(PixelFormat::UNKNOWN, errorCode);
    CHECK_ERROR_RETURN_RET_LOG(pixel == nullptr, false, "HdrComposeToMainPixel failed");
    std::shared_ptr sharedPixel = std::move(pixel);
    SetMainPixel(sharedPixel);
    DropAuxiliaryPicture(AuxiliaryPictureType::GAINMAP);
    return true;
}

static Media::Size GetGainmapSize(const ImageInfo& imageInfo, const HdrDecomposeOption& params)
{
    int32_t gainmapSizeDivisor = params.isFullSizeGainmap ? 1 : 2;
    Media::Size gainmapSize = {
        .width = imageInfo.size.width / gainmapSizeDivisor,
        .height = imageInfo.size.height / gainmapSizeDivisor,
    };
    gainmapSize.width = gainmapSize.width > 0 ? gainmapSize.width : 1;
    gainmapSize.height = gainmapSize.height > 0 ? gainmapSize.height : 1;
    return gainmapSize;
}
 
static int32_t AllocSdrDecomposeBuffer(const ImageInfo& imageInfo, const HdrDecomposeOption& params,
    sptr<SurfaceBuffer>& sdrSptr)
{
    sdrSptr = SurfaceBuffer::Create();
    CHECK_ERROR_RETURN_RET_LOG(sdrSptr == nullptr, ERR_MEDIA_MEMORY_ALLOC_FAILED,
        "AllocSdrDecomposeBuffer: create sdrSptr failed");
    BufferRequestConfig sdrConfig = {
        .width = imageInfo.size.width,
        .height = imageInfo.size.height,
        .strideAlignment = imageInfo.size.width,
        .format = ImageUtils::PixelFormat2GraphicFormat(params.desiredPixelFormat),
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError sdrError = sdrSptr->Alloc(sdrConfig);
    CHECK_ERROR_RETURN_RET_LOG(sdrError != GSERROR_OK, ERR_MEDIA_MEMORY_ALLOC_FAILED,
        "alloc sdrSptr failed: width=%{public}d, height=%{public}d, format=%{public}d, error=%{public}s",
        sdrConfig.width, sdrConfig.height, sdrConfig.format, GSErrorStr(sdrError).c_str());
    VpeUtils::SetSbMetadataType(sdrSptr, CM_IMAGE_HDR_VIVID_DUAL);
    VpeUtils::SetSbColorSpaceType(sdrSptr, CM_P3_FULL);
    return SUCCESS;
}

static int32_t AllocGainmapDecomposeBuffer(const ImageInfo& imageInfo, const HdrDecomposeOption& params,
    sptr<SurfaceBuffer>& gainmapSptr)
{
    gainmapSptr = SurfaceBuffer::Create();
    CHECK_ERROR_RETURN_RET_LOG(gainmapSptr == nullptr, ERR_MEDIA_MEMORY_ALLOC_FAILED,
        "AllocGainmapDecomposeBuffer: create gainmapSptr failed");
    Media::Size gainmapSize = GetGainmapSize(imageInfo, params);
    BufferRequestConfig gainmapConfig = {
        .width = gainmapSize.width,
        .height = gainmapSize.height,
        .strideAlignment = gainmapSize.width,
        .format = ImageUtils::PixelFormat2GraphicFormat(params.desiredPixelFormat),
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    GSError gainmapError = gainmapSptr->Alloc(gainmapConfig);
    CHECK_ERROR_RETURN_RET_LOG(gainmapError != GSERROR_OK, ERR_MEDIA_MEMORY_ALLOC_FAILED,
        "alloc gainmapSptr failed: width=%{public}d, height=%{public}d, format=%{public}d, error=%{public}s",
        gainmapConfig.width, gainmapConfig.height, gainmapConfig.format, GSErrorStr(gainmapError).c_str());
    VpeUtils::SetSbMetadataType(gainmapSptr, CM_METADATA_NONE);
    VpeUtils::SetSbColorSpaceType(gainmapSptr, CM_P3_FULL);
    return SUCCESS;
}
 
static int32_t PerformDecompose(VpeSurfaceBuffers& buffers)
{
    std::unique_ptr<VpeUtils> utils = std::make_unique<VpeUtils>();
    int32_t res = utils->ColorSpaceConverterDecomposeImage(buffers);
    CHECK_ERROR_RETURN_RET_LOG(res != VPE_ERROR_OK, ERR_IMAGE_DECOMPOSE_FAILED,
        "PerformDecompose: ColorSpaceConverterDecomposeImage failed: %{public}d", res);
    ImageUtils::FlushSurfaceBuffer(buffers.sdr);
    ImageUtils::FlushSurfaceBuffer(buffers.gainmap);
    return SUCCESS;
}
 
static int32_t ConvertBuffersToPixelMaps(VpeSurfaceBuffers& buffers, std::shared_ptr<PixelMap>& sdrPixelMap,
    std::shared_ptr<PixelMap>& gainmapPixelMap)
{
    sdrPixelMap = Picture::SurfaceBuffer2PixelMap(buffers.sdr);
    CHECK_ERROR_RETURN_RET_LOG(sdrPixelMap == nullptr,
        ERR_IMAGE_DECOMPOSE_FAILED, "ConvertBuffersToPixelMaps: sdr SurfaceBuffer2PixelMap failed");
    gainmapPixelMap = Picture::SurfaceBuffer2PixelMap(buffers.gainmap);
    CHECK_ERROR_RETURN_RET_LOG(gainmapPixelMap == nullptr,
        ERR_IMAGE_DECOMPOSE_FAILED, "ConvertBuffersToPixelMaps: gainmap SurfaceBuffer2PixelMap failed");
    return SUCCESS;
}
 
static std::unique_ptr<Picture> CreatePictureBySdrAndGainmap(std::shared_ptr<PixelMap>& sdrPixelMap,
    std::shared_ptr<PixelMap>& gainmapPixelMap, int32_t& errCode)
{
    if (sdrPixelMap == nullptr || gainmapPixelMap == nullptr) {
        IMAGE_LOGE("CreatePictureBySdrAndGainmap: input pixelmap is nullptr");
        errCode = ERR_IMAGE_DECOMPOSE_FAILED;
        return nullptr;
    }
 
    std::unique_ptr<Picture> picture = Picture::Create(sdrPixelMap);
    if (picture == nullptr) {
        IMAGE_LOGE("CreatePictureBySdrAndGainmap: Create picture failed");
        errCode = ERR_IMAGE_DECOMPOSE_FAILED;
        return nullptr;
    }
 
    Media::Size gainmapSize = {gainmapPixelMap->GetWidth(), gainmapPixelMap->GetHeight()};
    std::unique_ptr<AuxiliaryPicture> gainmap = AuxiliaryPicture::Create(gainmapPixelMap,
        AuxiliaryPictureType::GAINMAP, gainmapSize);
    if (gainmap == nullptr) {
        IMAGE_LOGE("CreatePictureBySdrAndGainmap: Create gainmap failed");
        errCode = ERR_IMAGE_DECOMPOSE_FAILED;
        return nullptr;
    }
 
    std::shared_ptr<AuxiliaryPicture> gainmapPtr = std::move(gainmap);
    picture->SetAuxiliaryPicture(gainmapPtr);
    return picture;
}
 
static int32_t ValidateHdrPixelMap(std::shared_ptr<PixelMap>& hdrPixelMap)
{
    CHECK_ERROR_RETURN_RET_LOG(hdrPixelMap == nullptr, ERR_IMAGE_INVALID_PARAM,
        "ValidateHdrPixelMap: hdrPixelMap is nullptr");
 
    CHECK_ERROR_RETURN_RET_LOG(hdrPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC,
        ERR_MEDIA_UNSUPPORT_OPERATION, "ValidateHdrPixelMap: hdrPixelMap is not DMA alloc");
 
    CHECK_ERROR_RETURN_RET_LOG(!ImageUtils::Is10Bit(hdrPixelMap->GetPixelFormat()),
        ERR_MEDIA_UNSUPPORT_OPERATION, "ValidateHdrPixelMap: hdrPixelMap is not 10-bit format");
 
    CHECK_ERROR_RETURN_RET_LOG(!hdrPixelMap->IsHdr(), ERR_MEDIA_UNSUPPORT_OPERATION,
        "ValidateHdrPixelMap: hdrPixelMap is not HDR");
    return SUCCESS;
}
 
static std::shared_ptr<PixelMap> ConvertHdrPixelMapIfNeeded(
    const std::shared_ptr<PixelMap>& hdrPixelMap, int32_t& errCode)
{
    errCode = SUCCESS;
    if (hdrPixelMap->GetPixelFormat() != PixelFormat::RGBA_F16) {
        return hdrPixelMap;
    }
#if !defined(CROSS_PLATFORM)
    if (hdrPixelMap->GetAllocatorType() != AllocatorType::DMA_ALLOC || hdrPixelMap->GetFd() == nullptr) {
        IMAGE_LOGE("ConvertHdrPixelMapIfNeeded: hdrPixelMap is not DMA alloc");
        errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        return nullptr;
    }
    sptr<SurfaceBuffer> sptrF16 = sptr<SurfaceBuffer>(reinterpret_cast<SurfaceBuffer*>(hdrPixelMap->GetFd()));
    ImageUtils::DumpHdrBufferEnabled(sptrF16, "DecomposeToPicture-RGBAF16-before-convert");
    std::unique_ptr<PixelMap> convertedPixelMap = std::make_unique<PixelMap>();
    if (!ImageUtils::ConvertRGBAF16ToRGBA1010102(hdrPixelMap, convertedPixelMap)) {
        IMAGE_LOGE("ConvertHdrPixelMapIfNeeded: ConvertRGBAF16ToRGBA1010102 failed");
        errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        return nullptr;
    }
#ifdef IMAGE_COLORSPACE_FLAG
    convertedPixelMap->InnerSetColorSpace(
        ColorManager::ColorSpace(ColorManager::ColorSpaceName::BT2020_HLG));
#endif
    sptr<SurfaceBuffer> sptr1010102 = sptr<SurfaceBuffer>(reinterpret_cast<SurfaceBuffer*>(convertedPixelMap->GetFd()));
    ImageUtils::DumpHdrBufferEnabled(sptr1010102, "DecomposeToPicture-RGBA1010102-after-convert");
    return std::move(convertedPixelMap);
#else
    return hdrPixelMap;
#endif
}

std::unique_ptr<Picture> Picture::DecomposeToPicture(std::shared_ptr<PixelMap> &hdrPixelMap, int32_t& errCode)
{
    HdrDecomposeOption params;
    return DecomposeToPicture(hdrPixelMap, params, errCode);
}

std::unique_ptr<Picture> Picture::DecomposeToPicture(
    std::shared_ptr<PixelMap> &hdrPixelMap, HdrDecomposeOption params, int32_t& errCode)
{
    errCode = SUCCESS;
    if (hdrPixelMap == nullptr) {
        errCode = ERR_IMAGE_INVALID_PARAM;
        return nullptr;
    }
    if (hdrPixelMap->GetPixelFormat() != PixelFormat::RGBA_F16 && !ImageUtils::Is10Bit(hdrPixelMap->GetPixelFormat())) {
        IMAGE_LOGE("DecomposeToPicture: unsupported input format %{public}d", hdrPixelMap->GetPixelFormat());
        errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        return nullptr;
    }
    if (params.desiredPixelFormat != PixelFormat::RGBA_8888 && params.desiredPixelFormat != PixelFormat::NV12 &&
        params.desiredPixelFormat != PixelFormat::NV21) {
        IMAGE_LOGE("DecomposeToPicture: unsupported desiredPixelFormat %{public}d", params.desiredPixelFormat);
        errCode = ERR_MEDIA_UNSUPPORT_OPERATION;
        return nullptr;
    }
    auto workingPixelMap = ConvertHdrPixelMapIfNeeded(hdrPixelMap, errCode);
    CHECK_ERROR_RETURN_RET_LOG(workingPixelMap == nullptr, nullptr,
        "DecomposeToPicture: ConvertHdrPixelMapIfNeeded failed");
    errCode = ValidateHdrPixelMap(workingPixelMap);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, nullptr,
        "DecomposeToPicture: ValidateHdrPixelMap failed, errCode=%{public}d", errCode);
    ImageInfo imageInfo;
    workingPixelMap->GetImageInfo(imageInfo);
    sptr<SurfaceBuffer> hdrSptr = sptr<SurfaceBuffer>(
        reinterpret_cast<SurfaceBuffer*>(workingPixelMap->GetFd()));
    ImageUtils::FlushSurfaceBuffer(hdrSptr);
    VpeSurfaceBuffers buffers = { .hdr = hdrSptr };
    errCode = AllocSdrDecomposeBuffer(imageInfo, params, buffers.sdr);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, nullptr,
        "DecomposeToPicture: AllocSdrDecomposeBuffer failed, errCode=%{public}d", errCode);
    errCode = AllocGainmapDecomposeBuffer(imageInfo, params, buffers.gainmap);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, nullptr,
        "DecomposeToPicture: AllocGainmapDecomposeBuffer failed, errCode=%{public}d", errCode);
    errCode = PerformDecompose(buffers);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, nullptr,
        "DecomposeToPicture: PerformDecompose failed, errCode=%{public}d", errCode);
    std::shared_ptr<PixelMap> sdrPixelMap;
    std::shared_ptr<PixelMap> gainmapPixelMap;
    errCode = ConvertBuffersToPixelMaps(buffers, sdrPixelMap, gainmapPixelMap);
    CHECK_ERROR_RETURN_RET_LOG(errCode != SUCCESS, nullptr,
        "DecomposeToPicture: ConvertBuffersToPixelMaps failed, errCode=%{public}d", errCode);

    return CreatePictureBySdrAndGainmap(sdrPixelMap, gainmapPixelMap, errCode);
}
} // namespace Media
} // namespace OHOS
