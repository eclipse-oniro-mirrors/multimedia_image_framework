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

#ifndef PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_HEIF_DECODER_IMPL_H
#define PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_HEIF_DECODER_IMPL_H

#include "HeifDecoder.h"

#ifdef HEIF_HW_DECODE_ENABLE
#include <set>

#include "heif_parser.h"
#include "hevc_sw_decode_param.h"
#include "image_type.h"
#include "surface_buffer.h"
#include "v2_1/icodec_image.h"

#ifdef IMAGE_COLORSPACE_FLAG
#include "color_space.h"
#endif

#include "image_fwk_ext_manager.h"

namespace OHOS {
    struct BufferRequestConfig;
}

namespace OHOS {
namespace ImagePlugin {
class HeifDecoderImpl : public HeifDecoder {
public:
    HeifDecoderImpl();

    ~HeifDecoderImpl() override;

    bool init(HeifStream *stream, HeifFrameInfo *frameInfo) override;

    bool getSequenceInfo(HeifFrameInfo *frameInfo, size_t *frameCount) override;

    bool setOutputColor(SkHeifColorFormat heifColor) override;

    bool decode(HeifFrameInfo *frameInfo) override;

    bool decodeSequence(int frameIndex, HeifFrameInfo *frameInfo) override;

    void setDstBuffer(uint8_t *dstBuffer, size_t rowStride, void *context) override;

    bool getScanline(uint8_t *dst) override;

    size_t skipScanlines(int count) override;

    bool getImageInfo(HeifFrameInfo *frameInfo) override;
    bool decodeGainmap() override;
    void setGainmapDstBuffer(uint8_t* dstBuffer, size_t rowStride) override {}
    bool getGainmapInfo(HeifFrameInfo* frameInfo) override;
    bool getTmapInfo(HeifFrameInfo* frameInfo) override;
    HeifImageHdrType getHdrType() override;
    void getVividMetadata(std::vector<uint8_t>& uwaInfo, std::vector<uint8_t>& displayInfo,
        std::vector<uint8_t>& lightInfo) override;
    void getISOMetadata(std::vector<uint8_t>& isoMetadata) override;
    void getErrMsg(std::string& errMsg) override;
    uint32_t getColorDepth() override;
    GridInfo GetGridInfo();
    std::shared_ptr<HeifImage> GetThumbnailImage();
    bool CheckAuxiliaryMap(Media::AuxiliaryPictureType type);
    bool GetXmpMetadata(std::vector<uint8_t>& xmpData);
    bool GetAuxiliaryXmpMetadata(Media::AuxiliaryPictureType type, std::vector<uint8_t>& xmpData);
    bool IsAuxiliaryMapMimeItem();
    bool setAuxiliaryMap(Media::AuxiliaryPictureType type);
    bool getAuxiliaryMapInfo(HeifFrameInfo* frameInfo);
    bool decodeAuxiliaryMap();
    void setAuxiliaryDstBuffer(uint8_t* dstBuffer, size_t dstSize, size_t rowStride, void *context);
    void getFragmentMetadata(Media::Rect& fragmentMetadata);
    bool SwDecode(bool isSharedMemory = false, uint32_t index = 0, bool isAnimationDecode = false);
    void GetMetadataBlob(std::vector<uint8_t>& metadata, Media::MetadataType type);
    bool GetHeifXmpMetadata(std::vector<uint8_t>& xmpData);
    bool GetHeifAuxiliaryXmpMetadata(Media::AuxiliaryPictureType type, std::vector<uint8_t>& xmpData);

    void SetDecodeRegion(int32_t colCount, int32_t rowCount, int32_t left, int32_t top, size_t rowStride);
    bool IsHeifHasAlphaImage();
    void SetPadding(int32_t widthPadding, int32_t heightPadding);
    bool IsHeifGainmapDivisibility(int32_t primaryDisplayWidth, int32_t primaryDisplayHeight);
    bool IsHeifGainmapYuv400();
    bool IsHeifAlphaYuv400();
    void SetSampleFormat(uint32_t sampleSize, ColorManager::ColorSpaceName colorSpaceName, bool isColorSpaceFromCicp);
    int32_t GetPrimaryLumaBitNum();
    HeifPixelFormat GetSourcePixelFormat() const;
    bool IsGainmapDivisibleBySampleSize(uint32_t sampleSize);
    void setGainmapDstBuffer(uint8_t* dstBuffer, size_t rowStride, void *context);
    void ClearGainmapDstBuffer();
    void SetColorSpaceSupportFlag(bool supported);
    bool GetHeifsFrameCount(uint32_t &sampleCount);
    bool IsHeifsImage();
    uint32_t GetHeifsDelayTime(uint32_t index, int32_t &value);
    uint32_t GetHeifsCanvasPixelSize(uint32_t index, int32_t &value, bool isWidth);
    void SetDstBufferSize(uint64_t byteCount);
    void SetDstPrimaryImageBufferSize(uint64_t byteCount);
    void SetDstImageInfo(uint32_t dstWidth, uint32_t dstHeight);
    void GetAnimationSize(OHOS::Media::Size &animationSize);
    bool IsWithoutPrimaryImageHeifs();
    bool IsYuv444Source();
    bool IsYuv444TenBitSource();
private:
    bool Reinit(HeifFrameInfo *frameInfo);

    void InitFrameInfo(HeifFrameInfo *frameInfo, const std::shared_ptr<HeifImage> &image);

    bool SeekRefGridRangeInfo(const std::shared_ptr<HeifImage> &image);

    void InitGridInfo(const std::shared_ptr<HeifImage> &image, GridInfo &gridInfo);

    void GetTileSize(const std::shared_ptr<HeifImage> &image, GridInfo &gridInfo, uint32_t &recursionCount);

    void GetRowColNum(GridInfo &gridInfo);

    GraphicPixelFormat GetInPixelFormat(const std::shared_ptr<HeifImage> &image);

    bool ProcessChunkHead(uint8_t *data, size_t len);

    bool copyToAshmem(std::vector<std::vector<uint8_t>> &inputs, std::vector<sptr<Ashmem>> &hwInputs);

    void SetHwDecodeInfo(GridInfo &gridInfo,
        OHOS::HDI::Codec::Image::V2_1::CodecHeifDecInfo &heifDecodeInfo);

    GSError HwSetColorSpaceData(sptr<SurfaceBuffer> &buffer, GridInfo &gridInfo);

    bool HwDecodeImage(std::shared_ptr<HeifImage> &image, GridInfo &gridInfo,
        sptr<SurfaceBuffer> *outBuffer, bool isPrimary, uint32_t recursionCount = 0);

    bool PrepareInput(std::vector<std::shared_ptr<HeifImage>> tileImages,
        std::vector<std::vector<uint8_t>> &inputs, size_t gridCount);

    bool IsRegionDecode();

    bool DoRegionDecodeForUnpacked(std::vector<std::shared_ptr<HeifImage>> tileImages, uint32_t decodeIndex,
        std::vector<std::vector<uint8_t>> &unPackedInput, std::shared_ptr<HeifImage> &tileImage);

    bool HwRegionDecodeForUnPacked(std::vector<std::shared_ptr<HeifImage>> tileImages,
        std::vector<std::vector<uint8_t>> &unPackedInput, size_t gridCount);

    bool HwPrepareUnPackedInput(std::vector<std::shared_ptr<HeifImage>> tileImages,
        std::vector<std::vector<uint8_t>> &unPackedInput, size_t gridCount);

    bool DoSwRegionDecode(std::vector<std::shared_ptr<HeifImage>> tileImages,
        std::vector<std::vector<uint8_t>> &inputs, std::shared_ptr<HeifImage> &tileImage, uint32_t decodeIndex);

    bool SwRegionDecode(std::vector<std::shared_ptr<HeifImage>> tileImages,
        std::vector<std::vector<uint8_t>> &inputs, size_t numGrid);

    bool IsGainmapGrid();

    bool AllocateHwOutputBuffer(sptr<SurfaceBuffer> &hwBuffer, bool isPrimary);

    static bool IsGridCountMatched(const GridInfo &gridInfo, size_t gridCount);

    bool HwDecodeGrids(std::shared_ptr<HeifImage> &image,
        GridInfo &gridInfo, sptr<SurfaceBuffer> &hwBuffer);

    bool HwDecodeIdenImage(std::shared_ptr<HeifImage> &image, GridInfo &gridInfo,
        sptr<SurfaceBuffer> *outBuffer, bool isPrimary, uint32_t recursionCount);

    bool HwDecodeSingleImage(std::shared_ptr<HeifImage> &image,
        GridInfo &gridInfo, sptr<SurfaceBuffer> &hwBuffer);

    bool HwDecodeMimeImage(std::shared_ptr<HeifImage> &image);

    bool SwDecodeImage(std::shared_ptr<HeifImage> &image, HevcSoftDecodeParam &param,
                       GridInfo &gridInfo, bool isPrimary);
    bool SwDecodeAuxiliaryImage(std::shared_ptr<HeifImage> &gainmapImage,
                                GridInfo &gainmapGridInfo, uint8_t *auxiliaryDstMemory);
    bool DoSwDecodeAuxiliaryImage(std::shared_ptr<HeifImage> &gainmapImage, GridInfo &gainmapGridInfo,
                                  sptr<SurfaceBuffer> &output, uint8_t *auxiliaryDstMemory);

    bool SwDecodeGrids(std::shared_ptr<HeifImage> &image, HevcSoftDecodeParam &param);

    bool SwDecodeIdenImage(std::shared_ptr<HeifImage> &image, HevcSoftDecodeParam &param,
                           GridInfo &gridInfo, bool isPrimary);

    bool SwDecodeSingleImage(std::shared_ptr<HeifImage> &image, HevcSoftDecodeParam &param);

    bool SwDecodeHeifsFrameImage(uint32_t index, HevcSoftDecodeParam &refParam, bool isStatic = false);

    bool HwApplyAlphaImage(std::shared_ptr<HeifImage> &masterImage, uint8_t *dstMemory, size_t dstRowStride);

    bool SwApplyAlphaImage(std::shared_ptr<HeifImage> &masterImage, uint8_t *dstMemory, size_t dstRowStride);

    bool ConvertHwBufferPixelFormat(sptr<SurfaceBuffer> &hwBuffer, GridInfo &gridInfo,
                                    uint8_t *dstMemory, size_t dstRowStride, bool isPrimary);

    bool IsDirectYUVDecode();

    bool IsAuxiliaryDirectYUVDecode(std::shared_ptr<HeifImage> &auxiliaryImage);

    void SetColorSpaceInfo(HeifFrameInfo* info, const std::shared_ptr<HeifImage>& image);

    void GetGainmapColorSpace(ColorManager::ColorSpaceName &gainmapColor);

    void SetHardwareDecodeErrMsg(const uint32_t width, const uint32_t height);

    bool CreateHeifsSwDecoder(HevcSoftDecodeParam &refParam, HeifsSoftwareCreateDecoderFunc createDecoderFunc);

    void DeleteHeifsSwDecoder();

    bool SwDecodeHeifsImage(uint32_t index, HevcSoftDecodeParam &param);

    bool SwDecodeHeifsOnceFrame(uint32_t index, const HevcSoftDecodeParam &refParam, bool isStatic = false);

    bool HasDecodedFrame(uint32_t index);

    bool AllocateBufferSize(HevcSoftDecodeParam &param, bool isStatic = false);

    void GetStaticAllocSize(uint32_t &width, uint32_t &height);

    bool CheckTotalBufferSize(bool isStatic);

    bool GetCheckedStaticAllocSize(uint32_t &width, uint32_t &height);

    bool AllocSurfaceBuffer(HevcSoftDecodeParam &param, uint32_t allocWidth, uint32_t allocHeight);

    void DeleteParamBuffer(HevcSoftDecodeParam &param);

    void DeleteParamsBuffer();

    bool GetSwDecodeHeifsDecodedParam(uint32_t index, HevcSoftDecodeParam &param);

    bool CopyParamBuffer(HevcSoftDecodeParam &dst, const HevcSoftDecodeParam &src);

    void SwDecodeHeifsStaticImage(HevcSoftDecodeParam &param);

    std::shared_ptr<HeifParser> parser_;
    std::shared_ptr<HeifImage> primaryImage_;
    Media::PixelFormat outPixelFormat_;
    Media::PixelFormat gainmapOutPixelFormat_ = Media::PixelFormat::RGBA_8888;
    HeifFrameInfo imageInfo_{};

    GridInfo gridInfo_ = {0, 0, false, 0, 0, 0, 0, 0};
    uint8_t *srcMemory_ = nullptr;
    uint8_t *dstMemory_;
    size_t dstRowStride_;
    SurfaceBuffer *dstHwBuffer_;
    typedef struct GridRegionInfo {
        uint32_t colCount;
        uint32_t rowCount;
        uint32_t left;
        uint32_t top;
        uint32_t heightPadding;
        uint32_t widthPadding;
        size_t rowStride;
        bool isGainmapImage;
    } GridRegionInfo;
    GridRegionInfo regionInfo_ = {0, 0, 0, 0, 0, 0, 0, false};

    std::shared_ptr<HeifImage> gainmapImage_ = nullptr;
    HeifFrameInfo gainmapImageInfo_{};
    uint8_t* gainmapDstMemory_;
    size_t gainmapDstRowStride_;

    std::shared_ptr<HeifImage> auxiliaryImage_ = nullptr;
    HeifFrameInfo auxiliaryImageInfo_{};
    GridInfo auxiliaryGridInfo_ = {0, 0, false, 0, 0, 0, 0, 0};
    uint8_t* auxiliaryDstMemory_;
    size_t auxiliaryDstRowStride_;
    size_t auxiliaryDstMemorySize_;
    bool isAuxiliaryDecode_ = false;
    bool isGainmapDecode_ = false;
    bool isPictureGainmap_ = false;
    SurfaceBuffer *auxiliaryDstHwbuffer_;
    SurfaceBuffer *gainMapDstHwbuffer_;
    uint32_t sampleSize_ = 1;
    OHOS::ColorManager::ColorSpaceName colorSpaceName_ = ColorManager::ColorSpaceName::NONE;
    bool isColorSpaceFromCicp_ = false;
    bool colorSpaceMatched_ = false;
    HeifFrameInfo tmapInfo_{};
    std::string errMsg_;

    GridInfo gainmapGridInfo_ = {0, 0, false, 0, 0, 0, 0, 0};

    std::shared_ptr<HeifImage> animationImage_ = nullptr;
    HeifFrameInfo animationImageInfo_{};

    IH265DEC_HANDLE* swDecHeifsHandle_ = nullptr;
    static inline Media::ImageFwkExtManager extManager_;
    std::map<uint32_t, HevcSoftDecodeParam> params_;
    bool isFirstFrameDecoded_ = false;
    uint32_t dstWidth_ = 0;
    uint32_t dstHeight_ = 0;
    uint64_t dstBufferSize_ = 0;
    uint64_t dstPrimaryImageBufferSize_ = 0;
    // Item ids of the iden chain currently being walked, used to reject a cyclic iden reference.
    std::set<heif_item_id> activeIdenIds_;
};
} // namespace ImagePlugin
} // namespace OHOS
#endif

#ifdef __cplusplus
extern "C" {
#endif

HeifDecoder* CreateHeifDecoderImpl(void);

#ifdef __cplusplus
}
#endif

#endif // PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_HEIF_DECODER_IMPL_H
