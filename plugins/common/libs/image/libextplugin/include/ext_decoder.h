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

#ifndef PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_EXT_DECODER_H
#define PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_EXT_DECODER_H

#include <atomic>
#include <cstdint>
#include <string>

#include "abs_image_decoder.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "display/composer/v1_2/display_composer_type.h"
#include "hardware/jpeg_hw_decoder.h"
#endif
#include "ext_stream.h"
#include "include/codec/SkCodec.h"
#include "nocopyable.h"
#include "plugin_class_base.h"
#include "jpeg_yuv_decoder/jpeg_decoder_yuv.h"
#include "heif_type.h"
#include "bandjpeg/fast_manager.h"

namespace OHOS {
    struct BufferRequestConfig;
}

namespace OHOS {
namespace ImagePlugin {
class ExtDecoder : public AbsImageDecoder, public OHOS::MultimediaPlugin::PluginClassBase, NoCopyable {
public:
    ExtDecoder();
    ~ExtDecoder() override;
    bool HasProperty(std::string key) override;
    uint32_t Decode(uint32_t index, DecodeContext &context) override;
    uint32_t DecodeToYuv420(uint32_t index, DecodeContext &context);
    uint32_t ProgressiveDecodeYuv(uint32_t index, DecodeContext &context);
    uint32_t ProgressiveDecodeRgb(uint32_t index, DecodeContext &context);
    #ifdef JPEG_HW_DECODE_ENABLE
    void InitJpegDecoder() override;
    uint32_t AllocOutputBuffer(DecodeContext &context, OHOS::HDI::Codec::Image::V2_1::CodecImageBuffer& outputBuffer);
    void ReleaseOutputBuffer(DecodeContext &context, Media::AllocatorType allocatorType);
    uint32_t HardWareDecode(DecodeContext &context);
    uint32_t DoHardWareDecode(DecodeContext &context);
    #endif
    uint32_t GifDecode(uint32_t index, DecodeContext &context, const uint64_t rowStride);
    uint32_t GetImageSize(uint32_t index, OHOS::Media::Size &size) override;
    uint32_t GetTopLevelImageNum(uint32_t &num) override;
    uint32_t PromoteIncrementalDecode(uint32_t index, ProgDecodeContext &context) override;
    uint32_t SetDecodeOptions(uint32_t index, const PixelDecodeOptions &opts, PlImageInfo &info) override;
    void Reset() override;
    void SetSource(InputDataStream &sourceStream) override;

    uint32_t GetImagePropertyInt(uint32_t index, const std::string &key, int32_t &value) override;
    uint32_t GetImagePropertyString(uint32_t index, const std::string &key, std::string &value) override;
    Media::ImageHdrType CheckHdrType() override;
    void ValidateAndCorrectMetaData(Media::HdrMetadata& metadata) override;
    uint32_t GetGainMapOffset() override;
    Media::HdrMetadata GetHdrMetadata(Media::ImageHdrType type) override;
    bool DecodeHeifGainMap(DecodeContext &context) override;
    bool GetHeifHdrColorSpace(ColorManager::ColorSpaceName &gainmap, ColorManager::ColorSpaceName &hdr) override;
    uint32_t GetHeifParseErr() override;
    bool DecodeHeifAuxiliaryMap(DecodeContext& context, Media::AuxiliaryPictureType type) override;
    bool CheckAuxiliaryMap(Media::AuxiliaryPictureType type) override;
    bool GetHeifFragmentMetadata(Media::Rect& metadata) override;
    bool IsHeifWithoutAlpha() override;
    bool IsProgressiveJpeg() override;
    bool IsYuv444TenBitSource() override;
#ifdef IMAGE_COLORSPACE_FLAG
    OHOS::ColorManager::ColorSpace GetPixelMapColorSpace() override;
    bool IsSupportICCProfile() override;
#endif
    bool GetHeifMetadataBlob(std::vector<uint8_t>& metadata, Media::MetadataType type) override;
    bool GetHeifXmpMetadata(std::vector<uint8_t>& xmpData) override;
    bool GetHeifAuxiliaryXmpMetadata(Media::AuxiliaryPictureType type, std::vector<uint8_t>& xmpData) override;
    void FillYuvInfo(DecodeContext &context, SkImageInfo &dstInfo);
    OHOS::Media::Size GetHeifRegionGridSize() override;
    uint32_t GetJfifProperty(SkCodec *codec, const std::string &key, int32_t &value);
#ifdef HEIF_HW_DECODE_ENABLE
    uint32_t GetHeifsProperty(SkCodec *codec, uint32_t index, const std::string &key, int32_t &value);
#endif
    OHOS::Media::Size GetAnimationImageSize() override;

private:
    typedef struct FrameCacheInfo {
        int width;
        int height;
        uint64_t rowStride;
        uint64_t byteCount;
    } FrameCacheInfo;

    typedef struct PlaneCopyInfo {
        uint8_t* buffer;
        int32_t stride;
        int32_t offset;
    } PlaneCopyInfo;

    typedef struct GainmapCropParam {
        uint8_t* srcBuffer;
        int32_t srcStride;
        uint8_t* dstBuffer;
        int32_t dstStride;
        int32_t top;
        int32_t left;
        int32_t pixelBytes;
        bool isYuvOrP010;
    } GainmapCropParam;

    typedef struct GainmapRegionCropInput {
        int32_t rowStride;
        uint8_t* srcBuffer;
        uint32_t gainmapWidth;
        uint32_t gainmapHeight;
        OHOS::Media::PixelFormat pixelFormat;
    } GainmapRegionCropInput;

    bool CheckCodec();
    bool CheckIndexValied(uint32_t index);
    bool DecodeHeader();
    std::string GetSourceYuvSampling(uint32_t index);
    bool IsSupportScaleOnDecode();
    bool GetScaledSize(int &dWidth, int &dHeight, float &scale);
    bool GetHardwareScaledSize(int &dWidth, int &dHeight, float &scale);
    int GetSoftwareScaledSize(int dwidth, int dheight);
    bool GetSampleSize(int dstWidth, int dstHeight);
    bool IsSupportCropOnDecode();
    bool IsSupportCropOnDecode(SkIRect &target);
    bool IsSupportHardwareDecode();
    bool IsDivisibleBySampleSize();
    void ValidateSampleSize();
    bool IsSupportSampleDecode(OHOS::Media::PixelFormat desiredFormat);
    bool IsYuv420Format(OHOS::Media::PixelFormat format) const;
    bool IsHeifToYuvDecode(const DecodeContext &context) const;
    uint32_t DoHeifToYuvDecode(DecodeContext &context);
    void UpdateDstInfoAndOutInfo(DecodeContext &context);
    uint32_t DoHeifSharedMemDecode(DecodeContext &context);
    bool IsHeifSharedMemDecode(DecodeContext &context);
    bool ConvertInfoToAlphaType(SkAlphaType &alphaType, OHOS::Media::AlphaType &outputType);
    bool ConvertInfoToColorType(SkColorType &format, OHOS::Media::PixelFormat &outputFormat);
    bool GetPropertyCheck(uint32_t index, const std::string &key, uint32_t &res);
    SkAlphaType ConvertToAlphaType(OHOS::Media::AlphaType desiredType, OHOS::Media::AlphaType &outputType);
    uint32_t PreDecodeCheck(uint32_t index);
    uint32_t PreDecodeCheckYuv(uint32_t index, OHOS::Media::PixelFormat desiredFormat);
    uint32_t ReadJpegData(uint8_t* jpegBuffer, uint32_t jpegBufferSize);
    JpegYuvFmt GetJpegYuvOutFmt(OHOS::Media::PixelFormat desiredFormat);
    bool ResetCodec();
    SkColorType ConvertToColorType(OHOS::Media::PixelFormat format, OHOS::Media::PixelFormat &outputFormat);
    uint32_t SetContextPixelsBuffer(uint64_t byteCount, DecodeContext &context);
    uint32_t CheckDecodeOptions(uint32_t index, const PixelDecodeOptions &opts);
    uint32_t CheckCropRect(const PixelDecodeOptions &opts);
    static void ReportImageType(SkEncodedImageFormat skEncodeFormat);
    bool CheckContext(const DecodeContext &context);
    uint32_t DmaMemAlloc(DecodeContext &context, uint64_t count, SkImageInfo &dstInfo);
    uint32_t JpegHwDmaMemAlloc(DecodeContext &context, uint64_t count, SkImageInfo &dstInfo);
    uint32_t DmaAlloc(DecodeContext &context, uint64_t count, const OHOS::BufferRequestConfig &requestConfig);
    uint32_t UpdateHeifYuvDataInfo(DecodeContext &context, SkImageInfo &heifInfo,
        uint32_t gridTileWidth, uint32_t gridTileHeight);
    uint32_t HeifYUVMemAlloc(DecodeContext &context, SkImageInfo &heifInfo);
    uint32_t DoHeifDecode(DecodeContext &context);
    uint32_t DoHeifToRgbDecode(DecodeContext &context);
    void SetHeifSampleSize(const PixelDecodeOptions &opts, int &dstWidth, int &dstHeight,
        SkColorType desireColor, SkAlphaType desireAlpha);
    bool IsSupportHeifHardwareDecode(const PixelDecodeOptions &opts);
    bool DoHeifSwDecode(DecodeContext &context);
    void SetHeifDecodeError(DecodeContext &context);
    void SetHeifParseError();
    uint32_t ConvertFormatToYUV(DecodeContext &context, SkImageInfo &skInfo,
        uint64_t byteCount, OHOS::Media::PixelFormat format);
    bool IsHeifToSingleHdrDecode(const DecodeContext &context) const;
    uint32_t AllocHeifSingleHdrBuffer(DecodeContext &context);
    uint32_t DoHeifToSingleHdrDecode(OHOS::ImagePlugin::DecodeContext &context);
    uint32_t HandleGifCache(uint8_t* src, uint8_t* dst, uint64_t rowStride, int dstHeight);
    uint32_t ParseGifMetadata();
    uint32_t GetGifHasGlobalColorMapInt(int32_t &value);
    uint32_t GetFramePixels(SkImageInfo& info, uint8_t* buffer, uint64_t rowStride, SkCodec::Options options);
    FrameCacheInfo InitFrameCacheInfo(const uint64_t rowStride, SkImageInfo info);
    bool FrameCacheInfoIsEqual(FrameCacheInfo& src, FrameCacheInfo& dst);
    void UpdateHardWareDecodeInfo(DecodeContext &context, const SkImageInfo& info);
    uint32_t ExtractHeifRegion(const PixelDecodeOptions &opts);
    bool IsHeifValidCrop(OHOS::Media::Rect &crop, SkImageInfo &info, int32_t gridInfoCols, int32_t gridInfoRows);
    void SetHeifDecodeRegion(DecodeContext &context, int32_t gridTileWidth, int32_t gridTileHeight);
    void UpdateHeifRegionDstInfo(DecodeContext &context);
    void UpdateHeifSKInfo(DecodeContext &context, uint64_t &rowStride);
    bool IsHeifRegionDecode();
    bool HeifGainMapRegionCrop(DecodeContext &gainmapRegionContext,
        const GainmapRegionCropInput& input);
    bool CropHeifGainmapRegionPixels(GainmapCropParam& param, uint32_t gainmapWidth,
        uint32_t gainmapHeight, int32_t cropWidth, int32_t cropHeight);
    struct GainmapRegionLayout {
        int32_t rowStride = 0;
        uint8_t* dstBuffer = nullptr;
        uint32_t gainmapWidth = 0;
        uint32_t gainmapHeight = 0;
        OHOS::Media::PixelFormat pixelFormat = OHOS::Media::PixelFormat::UNKNOWN;
        int32_t regionWidth = 0;
        int32_t regionHeight = 0;
        int32_t gridWidth = 0;
        int32_t gridHeight = 0;
        int32_t widthRatio = 0;
        int32_t heightRatio = 0;
    };
    bool PrepareGainmapRegion(const GainmapRegionCropInput& input, GainmapRegionLayout& layout);
    int32_t GetGainmapPixelBytes(OHOS::Media::PixelFormat format);
    bool CopyGainmapPlaneRows(const PlaneCopyInfo& src, const PlaneCopyInfo& dst,
        int32_t rowBytes, int32_t rowCount);
    bool CropHeifGainmapYPlane(const GainmapCropParam& param, int32_t cropWidth,
        int32_t cropHeight, int32_t& outRowBytes);
    bool CropHeifGainmapUVPlane(const GainmapCropParam& param, int32_t gainmapHeight,
        int32_t cropHeight, int32_t cropWidth, int32_t rowBytes);
    int32_t PixelFormatToHeifColorFormat(OHOS::Media::PixelFormat format);
    bool IsGainmapYuvOrP010Format(OHOS::Media::PixelFormat format);
    uint32_t AllocGainmapBuffer(DecodeContext &context, SkImageInfo &dstInfo, uint64_t byteCount);
    bool IsRegionDecodeSupported(uint32_t index, const PixelDecodeOptions &opts, PlImageInfo &info);
    uint32_t DoRegionDecode(DecodeContext &context);
    uint32_t ProgressiveDecodeRegion(DecodeContext &context);
    uint32_t PrepareProgressiveRegionParams(DecodeContext &context, SkImageInfo &decodeInfo,
        fast::image::bandjpeg::RegionDecodeParams &params);
    uint32_t AllocProgressiveRegionBuffer(DecodeContext &context, SkImageInfo &decodeInfo, bool &allocated);
    bool SetupProgressiveRegionBuffer(DecodeContext &context, bool allocated, const SkImageInfo &decodeInfo,
        fast::image::bandjpeg::RegionDecodeParams &params);
    void ApplyProgressiveRegionColorSpace(DecodeContext &context,
        const fast::image::bandjpeg::RegionDecodeParams &params);
    SkCodec::Result DoSampleDecode(DecodeContext &context);
    bool IsRawFormat(std::string &name);
    std::string GetPluginType() override
    {
        return "ext";
    }
    OHOS::Media::Size GetHeifGridTileSize() override;
    bool IsCr3Format();
    bool MakeCr3PreviewStream();
    void MakeRawPreviewStream(uint32_t offset, uint32_t length);

    bool IsHeifsDecode(DecodeContext &context);
    uint32_t DoHeifsDecode(OHOS::ImagePlugin::DecodeContext &context);
    uint32_t AvifDecode(uint32_t index, DecodeContext &context, uint64_t rowStride, uint64_t byteCount);
#ifdef HEIF_HW_DECODE_ENABLE
    uint32_t IsSupportedYuv444OutputFormat(Media::PixelFormat desired);
    Media::PixelFormat AdjustYuv444OutputFormat(Media::PixelFormat desired, bool is10BitSource) const;
    uint32_t CheckYuv444OutputFormat(const PixelDecodeOptions &opts, PlImageInfo &info);
#endif

    ImagePlugin::InputDataStream *stream_ = nullptr;
    std::unique_ptr<InputDataStream> previewStream_ = nullptr;
    uint32_t streamOff_ = 0;
    std::unique_ptr<SkCodec> codec_;
    SkImageInfo info_;
    OHOS::Media::Size animationSize_;
    SkImageInfo dstInfo_;
    SkCodec::Options dstOptions_;
    SkIRect dstSubset_;
    int32_t frameCount_ = 0;
    uint8_t *gifCache_ = nullptr;
    int gifCacheIndex_ = 0;
    FrameCacheInfo frameCacheInfo_ = {0, 0, 0, 0};
    // Per-decoder flags written by the lazy GIF metadata parse. The decoder is not used concurrently
    // (API contract); atomic keeps the flag read/write well defined for the metadata query path.
    std::atomic<bool> gifMetadataParsed_ {false};
    std::atomic<bool> gifHasGlobalColorMap_ {false};
    uint32_t heifParseErr_ = 0;
    std::shared_ptr<Media::PixelMap> reusePixelmap_ = nullptr;
    OHOS::Media::Rect desiredRegion_ = {0, 0, 0, 0};
    typedef struct HeifGridRegionInfo {
        int32_t colCount;
        int32_t rowCount;
        int32_t tileWidth;
        int32_t tileHeight;
        int32_t heightPadding;
        int32_t widthPadding;
        bool isGridType;
    } HeifGridRegionInfo;
    HeifGridRegionInfo heifGridRegionInfo_ = {0, 0, 0, 0, 0, 0, false};
    int32_t gridTileWidth_ = 0;
    int32_t gridTileHeight_ = 0;
#ifdef IMAGE_COLORSPACE_FLAG
    std::shared_ptr<OHOS::ColorManager::ColorSpace> dstColorSpace_ = nullptr;
    std::shared_ptr<OHOS::ColorManager::ColorSpace> srcColorSpace_ = nullptr;
    OHOS::ColorManager::ColorSpace GetSrcColorSpace(bool updateHeifColorSpace = true);
    ColorManager::ColorSpaceName GetCicpColorSpaceName(const skcms_ICCProfile *profile);
    void UpdateHeifColorSpace(ColorManager::ColorSpaceName cName, bool updateHeifColorSpace, bool fromCicp);
    uint32_t ApplyDesiredColorSpace(DecodeContext &context);
    uint32_t ApplyDesiredColorSpaceIfNeeded(DecodeContext &context);
    uint32_t ApplyFastGamutConversion(DecodeContext &context);
    bool IsSupportFastGamutConvert(bool isOutputYuv420Format);
    void PrepareFastGamutConvertParams(fast::image::RGBFormat format,
        SkAlphaType srcAlphaType, SkAlphaType dstAlphaType,
        fast::image::ColorInfo& srcColorInfo, fast::image::ColorInfo& dstColorInfo);
    struct FastGamutContext {
        bool enabled = false;
        SkImageInfo decodeInfo;
        fast::image::ColorInfo srcColorInfo;
        fast::image::ColorInfo dstColorInfo;
    };
    FastGamutContext BuildFastGamutContext(Media::PixelFormat pixelFormat, bool isOutputYuv420Format);
    bool ApplyFastGamutPostDecode(const FastGamutContext& fastCtx,
        uint8_t* dstBuffer, uint64_t rowStride, DecodeContext& context);
    OHOS::ColorManager::ColorSpaceName heifColorSpaceName_;
    bool heifIsColorSpaceFromCicp_ = false;
#endif

#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
    // hardware
    SkImageInfo hwDstInfo_;
    OHOS::Media::Size orgImgSize_;
    OHOS::Media::Size outputBufferSize_;
    OHOS::HDI::Display::Composer::V1_2::PixelFormat outputColorFmt_ =
        OHOS::HDI::Display::Composer::V1_2::PIXEL_FMT_RGBA_8888;
    static constexpr uint32_t ALIGN_8 = 8;
    static constexpr uint32_t ALIGN_16 = 16;
#endif
    OHOS::Media::CropAndScaleStrategy cropAndScaleStrategy_ = OHOS::Media::CropAndScaleStrategy::DEFAULT;
    OHOS::Media::Size regionDesiredSize_;
    bool supportRegionFlag_ = false;
    //Yuv
    OHOS::Media::Size desiredSizeYuv_;
    int softSampleSize_ = 1;
    uint32_t sampleSize_ = 1;
    std::string rawEncodedFormat_ = "";

    // hdr
    Media::ImageHdrType hdrType_ = Media::ImageHdrType::UNKNOWN;
    uint32_t gainMapOffset_ = 0;
#ifdef JPEG_HW_DECODE_ENABLE
    std::shared_ptr<JpegHardwareDecoder> hwDecoderPtr_ = nullptr;
    bool initJpegErr_ = false;
#endif

#ifdef JPEG_HW_TILE_DECODE_ENABLE
    friend class RSTBasedDecoder;
    friend class JpegHwRegionDecoder;
    friend class JpegHwFullDecoder;
#endif

};
} // namespace ImagePlugin
} // namespace OHOS

#endif // PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_EXT_DECODER_H
