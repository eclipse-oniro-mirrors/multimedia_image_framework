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

#include <mutex>
#include <algorithm>

#include "HeifDecoderImpl.h"

#include <memory>
#include <new>

#ifdef HEIF_HW_DECODE_ENABLE
#include <dlfcn.h>
#include <sys/timerfd.h>
#include <sys/mman.h>
#include "image_func_timer.h"
#include "image_system_properties.h"
#include "image_trace.h"
#include "image_utils.h"
#include "image_log.h"
#include "media_errors.h"
#include "metadata_convertor.h"
#include "v1_0/buffer_handle_meta_key_type.h"
#include "vpe_utils.h"
#include "iremote_object.h"
#include "iproxy_broker.h"
#include "color_utils.h"

#include "heif_impl/hevc_sw_decode_param.h"
#include "heif_impl/heif_common.h"

#include "SkImageInfo.h"

#if !defined(CROSS_PLATFORM)
#include <sys/ioctl.h>
#include <linux/dma-buf.h>
#endif

#include <cmath>
#include <sstream>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN

#undef LOG_TAG
#define LOG_TAG "HeifDecoderImpl"

#define IS_VALID_GAINMAP_DIVISOR(x) ((x) == 1 || (x) == 2 || (x) == 4)

namespace OHOS {
namespace ImagePlugin {
using namespace Media;

using namespace OHOS::HDI::Display::Graphic::Common::V1_0;
const static int LUMA_8_BIT = 8;
const static int LUMA_10_BIT = 10;
const static int DEGREE_360 = 360;
const static int CHUNK_HEAD_OFFSET_1 = 1;
const static int CHUNK_HEAD_OFFSET_2 = 2;
const static int CHUNK_HEAD_OFFSET_3 = 3;
const static int CHUNK_HEAD_SHIFT_8 = 8;
const static int CHUNK_HEAD_SHIFT_16 = 16;
const static int CHUNK_HEAD_SHIFT_24 = 24;
const static int CHUNK_HEAD_SIZE = 4;
const static int PIXEL_OFFSET_0 = 0;
const static int PIXEL_OFFSET_1 = 1;
const static int PIXEL_OFFSET_2 = 2;
const static int PIXEL_OFFSET_3 = 3;
const static int PIXEL_SIZE_4 = 4;
const static int MAX_ALPHA = 255;

const static int GRID_NUM_2 = 2;
const static uint32_t HEIF_HARDWARE_TILE_MIN_DIM = 128;
const static uint32_t HEIF_HARDWARE_TILE_MAX_DIM = 4096;
const static uint32_t HEIF_HARDWARE_DISPLAY_MIN_DIM = 128;
const static uint32_t MAX_HEIF_GAINMAP_DIM = 20000;
const static int IMAGE_ID = 123;

const static uint16_t BT2020_PRIMARIES = 9;
const static std::string HEIF_SHAREMEM_NAME = "HeifRawData";
const static uint32_t FULL_RANGE_FLAG = 1;
const static int INVALID_GRID_FLAG = -1;
// The maximum recursion depth of heif iden type.
const static uint32_t MAX_IDEN_RECURSION_COUNT = 300;

#if !defined(CROSS_PLATFORM)
#define DMA_BUF_SET_TYPE _IOW(DMA_BUF_BASE, 2, const char *)
#endif

const std::map<AuxiliaryPictureType, std::string> HEIF_AUXTTYPE_ID_MAP = {
    {AuxiliaryPictureType::GAINMAP, HEIF_AUXTTYPE_ID_GAINMAP},
    {AuxiliaryPictureType::DEPTH_MAP, HEIF_AUXTTYPE_ID_DEPTH_MAP},
    {AuxiliaryPictureType::UNREFOCUS_MAP, HEIF_AUXTTYPE_ID_UNREFOCUS_MAP},
    {AuxiliaryPictureType::LINEAR_MAP, HEIF_AUXTTYPE_ID_LINEAR_MAP},
    {AuxiliaryPictureType::FRAGMENT_MAP, HEIF_AUXTTYPE_ID_FRAGMENT_MAP},
    {AuxiliaryPictureType::FRAGMENT_MAP, HEIF_AUXTTYPE_ID_FRAGMENT_MAP},
    {AuxiliaryPictureType::SNAP_MAP, HEIF_AUXTTYPE_ID_SNAP_MAP},
    {AuxiliaryPictureType::SNAP_GAINMAP, HEIF_AUXTTYPE_ID_SNAP_GAINMAP},
    {AuxiliaryPictureType::PAN_MAP, HEIF_AUXTTYPE_ID_PAN_MAP},
    {AuxiliaryPictureType::PAN_GAINMAP, HEIF_AUXTTYPE_ID_PAN_GAINMAP},
    {AuxiliaryPictureType::LHDR_GAINMAP, HEIF_AUXTTYPE_ID_LHDR_GAINMAP},
    {AuxiliaryPictureType::DEPTH_IMAGE, HEIF_AUXTTYPE_ID_DEPTH_IMAGE},
    {AuxiliaryPictureType::LINEAR_IMAGE, HEIF_AUXTTYPE_ID_LINEAR_IMAGE},
};

namespace {
// extManager_ is shared by every HeifDecoderImpl instance of the process, so loading the extension
// library and publishing its entry points must not race between decoding threads. Take the pointers
// under a lock and call the local snapshot afterwards.
std::mutex gExtManagerMutex;

struct ExtDecodeFuncs {
    HevcSoftwareDecodeFunc hevcDecode = nullptr;
    HeifsSoftwareDecodeFunc heifsDecode = nullptr;
    HeifsSoftwareCreateDecoderFunc heifsCreateDecoder = nullptr;
    HeifsSoftwareDeleteDecoderFunc heifsDeleteDecoder = nullptr;
};

bool GetExtDecodeFuncs(Media::ImageFwkExtManager &manager, ExtDecodeFuncs &funcs)
{
    std::lock_guard<std::mutex> lock(gExtManagerMutex);
    CHECK_ERROR_RETURN_RET(!manager.LoadImageFwkExtNativeSo(), false);
    funcs.hevcDecode = manager.hevcSoftwareDecodeFunc_;
    funcs.heifsDecode = manager.heifsSoftwareDecodeFunc_;
    funcs.heifsCreateDecoder = manager.heifsSoftwareCreateDecoderFunc_;
    funcs.heifsDeleteDecoder = manager.heifsSoftwareDeleteDecoderFunc_;
    return true;
}

// Marks an iden item as being walked. A repeated item id means the reference chain is cyclic, which
// the depth counter alone would only stop after MAX_IDEN_RECURSION_COUNT useless recursions.
class IdChainGuard {
public:
    IdChainGuard(std::set<heif_item_id> &activeIds, heif_item_id id)
        : activeIds_(activeIds), id_(id), inserted_(activeIds.insert(id).second) {}

    ~IdChainGuard()
    {
        if (inserted_) {
            activeIds_.erase(id_);
        }
    }

    bool IsCyclic() const { return !inserted_; }

private:
    std::set<heif_item_id> &activeIds_;
    heif_item_id id_;
    bool inserted_;
};
} // namespace

#if !defined(CROSS_PLATFORM)
static const std::map<PixelFormat, int32_t> PIXELFORMAT_TOGRAPHIC_MAP = {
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

static std::mutex g_codecMtxDecode;
static sptr<OHOS::HDI::Codec::Image::V2_1::ICodecImage> g_codecMgrDecode;
class HeifDecodeDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    void OnRemoteDied(const wptr<OHOS::IRemoteObject>& object) override
    {
        IMAGE_LOGW("codec_image_service died");
        std::lock_guard<std::mutex> lk(g_codecMtxDecode);
        g_codecMgrDecode = nullptr;
    }
};

static sptr<OHOS::HDI::Codec::Image::V2_1::ICodecImage> GetCodecManager()
{
    std::lock_guard<std::mutex> lk(g_codecMtxDecode);
    if (g_codecMgrDecode) {
        return g_codecMgrDecode;
    }
    IMAGE_LOGI("need to get ICodecImage");
    g_codecMgrDecode = OHOS::HDI::Codec::Image::V2_1::ICodecImage::Get();
    bool cond = g_codecMgrDecode == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, nullptr, "ICodecImage get failed");
    bool isDeathRecipientAdded = false;
    const sptr<OHOS::IRemoteObject> &remote =
        OHOS::HDI::hdi_objcast<OHOS::HDI::Codec::Image::V2_1::ICodecImage>(g_codecMgrDecode);
    if (remote) {
        sptr<HeifDecodeDeathRecipient> deathCallBack(new HeifDecodeDeathRecipient());
        isDeathRecipientAdded = remote->AddDeathRecipient(deathCallBack);
    }
    if (!isDeathRecipientAdded) {
        IMAGE_LOGI("failed to add deathRecipient for ICodecImage!");
    }
    return g_codecMgrDecode;
}

static void ReinitGridinfo(GridInfo &gridInfo, GridInfo tempGridInfo)
{
    gridInfo.displayWidth = tempGridInfo.displayWidth;
    gridInfo.displayHeight = tempGridInfo.displayHeight;
    gridInfo.cols = tempGridInfo.cols;
    gridInfo.rows = tempGridInfo.rows;
}

static PixelFormat SkHeifColorFormat2PixelFormat(SkHeifColorFormat format)
{
    PixelFormat res = PixelFormat::UNKNOWN;
    switch (format) {
        case kHeifColorFormat_RGB565:
            res = PixelFormat::RGB_565;
            break;
        case kHeifColorFormat_RGBA_8888:
            res = PixelFormat::RGBA_8888;
            break;
        case kHeifColorFormat_BGRA_8888:
            res = PixelFormat::BGRA_8888;
            break;
        case kHeifColorFormat_NV12:
            res = PixelFormat::NV12;
            break;
        case kHeifColorFormat_NV21:
            res = PixelFormat::NV21;
            break;
        case kHeifColorFormat_RGBA_1010102:
            res = PixelFormat::RGBA_1010102;
            break;
        case kHeifColorFormat_P010_NV12:
            res = PixelFormat::YCBCR_P010;
            break;
        case kHeifColorFormat_P010_NV21:
            res = PixelFormat::YCRCB_P010;
            break;
        default:
            IMAGE_LOGE("Unsupported dst pixel format: %{public}d", format);
            break;
    }
    return res;
}

HeifDecoderImpl::HeifDecoderImpl()
    : outPixelFormat_(PixelFormat::RGBA_8888),
    dstMemory_(nullptr), dstRowStride_(0), dstHwBuffer_(nullptr),
    regionInfo_({0, 0, 0, 0, 0, 0, 0, false}),
    gainmapDstMemory_(nullptr), gainmapDstRowStride_(0),
    auxiliaryDstMemory_(nullptr), auxiliaryDstRowStride_(0),
    auxiliaryDstMemorySize_(0), isAuxiliaryDecode_(false),
    auxiliaryDstHwbuffer_(nullptr), gainMapDstHwbuffer_(nullptr) {}

HeifDecoderImpl::~HeifDecoderImpl()
{
    if (srcMemory_ != nullptr) {
        delete[] srcMemory_;
    }
    DeleteHeifsSwDecoder();
    DeleteParamsBuffer();
}

bool HeifDecoderImpl::init(HeifStream *stream, HeifFrameInfo *frameInfo)
{
    ImageTrace trace("HeifDecoderImpl::init");
    CHECK_ERROR_RETURN_RET(!stream, false);
    // The decoder takes ownership of the stream. Hold it in a unique_ptr so every early return below
    // (invalid size, allocation failure, short read, parser error) releases the stream and the resources it owns.
    std::unique_ptr<HeifStream> streamOwner(stream);
    size_t fileLength = streamOwner->getLength();
    if (srcMemory_ == nullptr) {
        // Keep the same 300MB stream cap as AvifDecoderImpl so a malformed size field cannot trigger an
        // unbounded allocation.
        constexpr size_t MAX_STREAM_LEN = 300 * 1024 * 1024;
        if (fileLength == 0 || fileLength > MAX_STREAM_LEN) {
            IMAGE_LOGE("invalid file size:%{public}zu", fileLength);
            return false;
        }
        // The short-read check below rejects partial reads, so a full read always overwrites the
        // entire buffer; zero initialization only adds a redundant memset for up to 300MB.
        srcMemory_ = new (std::nothrow) uint8_t[fileLength];
        CHECK_ERROR_RETURN_RET(!srcMemory_, false);
        size_t readLen = streamOwner->read(srcMemory_, fileLength);
        if (readLen != fileLength) {
            IMAGE_LOGE("read file failed, expect:%{public}zu, actual:%{public}zu", fileLength, readLen);
            delete[] srcMemory_;
            srcMemory_ = nullptr;
            return false;
        }
    }

    heif_error err = HeifParser::MakeFromMemory(srcMemory_, fileLength, false, &parser_);
    bool cond = (parser_ == nullptr || err != heif_error_ok);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "make heif parser failed, err: %{public}d", err);
    primaryImage_ = parser_->GetPrimaryImage();
    cond = (primaryImage_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "heif primary image is null");
    gainmapImage_ = parser_->GetGainmapImage();
    std::shared_ptr<HeifImage> tmapImage = parser_->GetTmapImage();
    if (tmapImage != nullptr) {
        InitFrameInfo(&tmapInfo_, tmapImage);
    }
    animationImage_ = parser_->GetAnimationImage();
    if (animationImage_ != nullptr) {
        InitFrameInfo(&animationImageInfo_, animationImage_);
    }
    return Reinit(frameInfo);
}

GridInfo HeifDecoderImpl::GetGridInfo()
{
    return gridInfo_;
}

std::shared_ptr<HeifImage> HeifDecoderImpl::GetThumbnailImage()
{
    CHECK_ERROR_RETURN_RET_LOG(!primaryImage_, nullptr, "Primary image is not init");
    auto thumbImages = primaryImage_->GetThumbnailImages();
    CHECK_ERROR_RETURN_RET_LOG(thumbImages.empty(), nullptr, "Heif parser has not thumbnail Images.");
    return thumbImages[0];
}

bool HeifDecoderImpl::CheckAuxiliaryMap(AuxiliaryPictureType type)
{
    CHECK_ERROR_RETURN_RET_LOG(!parser_, false, "Heif parser is nullptr.");

    auto iter = HEIF_AUXTTYPE_ID_MAP.find(type);
    switch (type) {
        case AuxiliaryPictureType::GAINMAP:
            auxiliaryImage_ = parser_->GetGainmapImage();
            break;
        case AuxiliaryPictureType::DEPTH_MAP:
        case AuxiliaryPictureType::UNREFOCUS_MAP:
        case AuxiliaryPictureType::LINEAR_MAP:
        case AuxiliaryPictureType::FRAGMENT_MAP:
        case AuxiliaryPictureType::SNAP_MAP:
        case AuxiliaryPictureType::SNAP_GAINMAP:
        case AuxiliaryPictureType::PAN_MAP:
        case AuxiliaryPictureType::PAN_GAINMAP:
        case AuxiliaryPictureType::LHDR_GAINMAP:
        case AuxiliaryPictureType::DEPTH_IMAGE:
        case AuxiliaryPictureType::LINEAR_IMAGE:
            auxiliaryImage_ = parser_->GetAuxiliaryMapImage(iter->second);
            break;
        case AuxiliaryPictureType::THUMBNAIL:
            auxiliaryImage_ = this->GetThumbnailImage();
            break;
        default:
            auxiliaryImage_ = nullptr;
            IMAGE_LOGE("Invalid AuxiliaryPictureType: %{public}d", type);
            break;
    }

    CHECK_ERROR_RETURN_RET_LOG(!auxiliaryImage_, false, "Auxiliary map type that does not exist");

    return true;
}

bool HeifDecoderImpl::GetHeifXmpMetadata(std::vector<uint8_t>& xmpData)
{
    CHECK_ERROR_RETURN_RET_LOG(!parser_, false, "Heif parser is nullptr.");
    CHECK_ERROR_RETURN_RET_LOG(!primaryImage_, false, "Primary image is nullptr.");
    auto xmpMeta = parser_->ExtractXmpMetadata(primaryImage_);
    CHECK_ERROR_RETURN_RET_LOG(!xmpMeta, false, "XMP metadata not found.");
    CHECK_ERROR_RETURN_RET_LOG(xmpMeta->mData.empty(), false, "XMP metadata data is empty.");
    xmpData = xmpMeta->mData;
    return true;
}

bool HeifDecoderImpl::GetHeifAuxiliaryXmpMetadata(AuxiliaryPictureType type, std::vector<uint8_t>& xmpData)
{
    CHECK_ERROR_RETURN_RET_LOG(!parser_, false, "Heif parser is nullptr.");
    auto iter = HEIF_AUXTTYPE_ID_MAP.find(type);
    CHECK_ERROR_RETURN_RET_LOG(iter == HEIF_AUXTTYPE_ID_MAP.end(), false, "Invalid auxiliary picture type.");
    std::shared_ptr<HeifImage> auxImage;
    if (type == AuxiliaryPictureType::GAINMAP) {
        auxImage = parser_->GetGainmapImage();
    } else {
        auxImage = parser_->GetAuxiliaryMapImage(iter->second);
    }
    CHECK_ERROR_RETURN_RET_LOG(!auxImage, false, "Auxiliary image not found.");
    auto xmpMeta = parser_->ExtractXmpMetadata(auxImage);
    CHECK_ERROR_RETURN_RET_LOG(!xmpMeta, false, "XMP metadata not found in auxiliary image.");
    CHECK_ERROR_RETURN_RET_LOG(xmpMeta->mData.empty(), false, "XMP metadata data is empty.");
    xmpData = xmpMeta->mData;
    return true;
}

bool HeifDecoderImpl::IsAuxiliaryMapMimeItem()
{
    CHECK_ERROR_RETURN_RET_LOG(!auxiliaryImage_, false, "Auxiliary image is nullptr.");
    CHECK_ERROR_RETURN_RET_LOG(!parser_, false, "Heif parser is nullptr.");
    auto itemType = parser_->GetItemType(auxiliaryImage_->GetItemId());
    return itemType == "mime";
}

bool HeifDecoderImpl::setAuxiliaryMap(AuxiliaryPictureType type)
{
    bool cond = auxiliaryImage_ == nullptr && !CheckAuxiliaryMap(type);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "make heif parser failed");
    isPictureGainmap_ = false;
    if (type == AuxiliaryPictureType::GAINMAP) {
        isPictureGainmap_ = true;
    }
    InitFrameInfo(&auxiliaryImageInfo_, auxiliaryImage_);
    InitGridInfo(auxiliaryImage_, auxiliaryGridInfo_);
    return true;
}

bool HeifDecoderImpl::Reinit(HeifFrameInfo *frameInfo)
{
    InitFrameInfo(&imageInfo_, primaryImage_);
    InitGridInfo(primaryImage_, gridInfo_);
    if (gainmapImage_ != nullptr) {
        InitFrameInfo(&gainmapImageInfo_, gainmapImage_);
        InitGridInfo(gainmapImage_, gainmapGridInfo_);
    }
    if (frameInfo != nullptr) {
        *frameInfo = imageInfo_;
    }
    return true;
}

void HeifDecoderImpl::InitFrameInfo(HeifFrameInfo *info, const std::shared_ptr<HeifImage> &image)
{
    CHECK_ERROR_RETURN_LOG(!info || !image, "InitFrameInfo info or image is null");
    CHECK_ERROR_RETURN_LOG(!parser_, "InitFrameInfo parser is null");
    info->mWidth = image->GetOriginalWidth();
    info->mHeight = image->GetOriginalHeight();
    info->mRotationAngle = (DEGREE_360 - image->GetRotateDegrees()) % DEGREE_360;
    info->mBytesPerPixel = static_cast<uint32_t>(ImageUtils::GetPixelBytes(outPixelFormat_));
    info->mDurationUs = 0;
    SetColorSpaceInfo(info, image);
    if (info->mIccData.empty() && !info->hasNclxColor && (parser_->GetItemType(image->GetItemId())== "grid")) {
        std::vector<std::shared_ptr<HeifImage>> tileImages;
        parser_->GetTileImages(image->GetItemId(), tileImages);
        if (!tileImages.empty()) {
            SetColorSpaceInfo(info, tileImages[0]);
        }
    }
}

void HeifDecoderImpl::SetColorSpaceInfo(HeifFrameInfo* info, const std::shared_ptr<HeifImage>& image)
{
    auto &iccProfile = image->GetRawColorProfile();
    size_t iccSize = iccProfile != nullptr ? iccProfile->GetData().size() : 0;
    constexpr size_t MAX_ICC_SIZE = 4 * 1024 * 1024;
    if (iccSize > 0 && iccSize <= MAX_ICC_SIZE) {
        auto iccProfileData = iccProfile->GetData().data();
        info->mIccData.assign(iccProfileData, iccProfileData + iccSize);
    } else {
        info->mIccData.clear();
    }
    auto& nclx = image->GetNclxColorProfile();
    if (nclx != nullptr) {
        info->hasNclxColor = true;
        info->nclxColor.colorPrimaries = nclx->GetColorPrimaries();
        info->nclxColor.transferCharacteristics = nclx->GetTransferCharacteristics();
        info->nclxColor.matrixCoefficients = nclx->GetMatrixCoefficients();
        info->nclxColor.fullRangeFlag = nclx->GetFullRangeFlag();
    } else {
        info->hasNclxColor = false;
    }
}

bool HeifDecodeImpl::SeekRefGridRangeInfo(const std::shared_ptr<HeifImage> &image)
{
    CHECK_ERROR_RETURN_RET(!parser_ || !image, false);
    std::string imageType = parser_->GetItemType(image->GetItemId());
    CHECK_ERROR_RETURN_RET_LOG(imageType != "grid", false, "seek grid error, type is : %{public}s",
        imageType.c_str());
    std::vector<std::shared_ptr<HeifImage>> tileImages;
    parser_->GetTileImages(image->GetItemId(), tileImages);
    CHECK_ERROR_RETURN_RET_LOG(tileImages.empty() || !tileImages[0], false, "grid image has no tile image");
    auto firstTileImage = tileImages[0];
    int range = firstTileImage->GetColorRangeFlag();
    image->setColorRangeFlag(range);
    IMAGE_LOGD("set grid from ref grid is %{public}d", range);
    return true;
}

void HeifDecoderImpl::InitGridInfo(const std::shared_ptr<HeifImage> &image, GridInfo &gridInfo)
{
    CHECK_ERROR_RETURN_LOG(!image, "InitGridInfo image is null");
    gridInfo.displayWidth = image->GetOriginalWidth();
    gridInfo.displayHeight = image->GetOriginalHeight();
    uint32_t recursionCount = 0;
    GetTileSize(image, gridInfo, recursionCount);
    GetRowColNum(gridInfo);
    if (image->GetColorRangeFlag() == INVALID_GRID_FLAG) {
        CHECK_DEBUG_RETURN_LOG(!SeekRefGridRangeInfo(image),
            "HeifDecoderImpl:: InitGridInfo Failed to get range value");
    }
    gridInfo.colorRangeFlag = image->GetColorRangeFlag();
    IMAGE_LOGD("HeifDecoderImpl::InitGridInfo gridInfo.colorRangeFlag: %{public}d", gridInfo.colorRangeFlag);
}

void HeifDecoderImpl::GetTileSize(const std::shared_ptr<HeifImage> &image,
    GridInfo &gridInfo, uint32_t &recursionCount)
{
    CHECK_ERROR_RETURN_LOG(!image, "GetTileSize image is null");
    CHECK_ERROR_RETURN_LOG(!parser_, "GetTileSize parser is null");
    recursionCount++;
    bool cond = recursionCount > MAX_IDEN_RECURSION_COUNT;
    CHECK_ERROR_RETURN(cond);

    std::string imageType = parser_->GetItemType(image->GetItemId());
    if (imageType == "hvc1" || image->IsMovieImage()) {
        gridInfo.tileWidth = image->GetOriginalWidth();
        gridInfo.tileHeight = image->GetOriginalHeight();
        return;
    }
    if (imageType == "iden") {
        IdChainGuard idChainGuard(activeIdenIds_, image->GetItemId());
        CHECK_ERROR_RETURN_LOG(idChainGuard.IsCyclic(), "cyclic iden reference: %{public}u", image->GetItemId());
        std::shared_ptr<HeifImage> idenImage;
        parser_->GetIdenImage(image->GetItemId(), idenImage);
        if (idenImage != nullptr && idenImage != image) {
            GetTileSize(idenImage, gridInfo, recursionCount);
        }
        return;
    }
    CHECK_ERROR_RETURN_LOG(imageType != "grid", "GetTileSize unsupported image type: %{public}s",
        imageType.c_str());
    std::vector<std::shared_ptr<HeifImage>> tileImages;
    parser_->GetTileImages(image->GetItemId(), tileImages);
    CHECK_ERROR_RETURN_LOG(tileImages.empty() || !tileImages[0], "grid image has no tile image");
    gridInfo.tileWidth = tileImages[0]->GetOriginalWidth();
    gridInfo.tileHeight = tileImages[0]->GetOriginalHeight();
}

void HeifDecoderImpl::GetRowColNum(GridInfo &gridInfo)
{
    if (gridInfo.tileWidth != 0) {
        gridInfo.cols = static_cast<size_t>(ceil((double)gridInfo.displayWidth / (double)gridInfo.tileWidth));
    }
    if (gridInfo.tileHeight != 0) {
        gridInfo.rows = static_cast<size_t>(ceil((double)gridInfo.displayHeight / (double)gridInfo.tileHeight));
    }
}

GraphicPixelFormat HeifDecoderImpl::GetInPixelFormat(const std::shared_ptr<HeifImage> &image)
{
    return (image != nullptr && image->GetLumaBitNum() == LUMA_10_BIT) ?
            GRAPHIC_PIXEL_FMT_YCBCR_P010 : GRAPHIC_PIXEL_FMT_YCBCR_420_SP;
}

bool HeifDecoderImpl::getSequenceInfo(HeifFrameInfo *frameInfo, size_t *frameCount)
{
    // unimplemented
    return false;
}

bool HeifDecoderImpl::setOutputColor(SkHeifColorFormat heifColor)
{
    outPixelFormat_ = SkHeifColorFormat2PixelFormat(heifColor);
    imageInfo_.mBytesPerPixel = static_cast<uint32_t>(ImageUtils::GetPixelBytes(outPixelFormat_));
    return outPixelFormat_ != PixelFormat::UNKNOWN;
}

bool HeifDecoderImpl::copyToAshmem(std::vector<std::vector<uint8_t>> &inputs, std::vector<sptr<Ashmem>> &hwInputs)
{
    ImageTrace trace("HeifDecoderImpl::copyToAshmem, total size: %d", inputs.size());
    hwInputs.clear();
    hwInputs.reserve(inputs.size());
    for (auto& input : inputs) {
        size_t size = input.size();
        sptr<Ashmem> mem = Ashmem::CreateAshmem(HEIF_SHAREMEM_NAME.c_str(), size);
        CHECK_ERROR_RETURN_RET_LOG(!mem, false, "AshmemCreate failed");
        CHECK_ERROR_RETURN_RET_LOG(!mem->MapAshmem(PROT_READ | PROT_WRITE), false, "Ashmem map failed");
        if (!mem->WriteToAshmem(input.data(), size, 0)) {
            IMAGE_LOGE("memcpy_s failed with error");
            hwInputs.clear();
            return false;
        }
        hwInputs.push_back(mem);
    }
    return true;
}

GSError HeifDecoderImpl::HwSetColorSpaceData(sptr<SurfaceBuffer>& buffer, GridInfo &gridInfo)
{
    CHECK_ERROR_RETURN_RET_LOG(!buffer, GSERROR_NO_BUFFER, "HwSetColorSpaceData buffer is nullptr");
    if (isGainmapDecode_ || isAuxiliaryDecode_) {
        GetGainmapColorSpace(colorSpaceName_);
    }
    auto colorSpaceSearch = ColorUtils::COLORSPACE_NAME_TO_COLORINFO_MAP.find(colorSpaceName_);
    CM_ColorSpaceInfo colorSpaceInfo =
        (colorSpaceSearch != ColorUtils::COLORSPACE_NAME_TO_COLORINFO_MAP.end()) ? colorSpaceSearch->second :
        CM_ColorSpaceInfo {COLORPRIMARIES_BT601_P, TRANSFUNC_BT709, MATRIX_BT601_P, RANGE_FULL};
    // 1 : range -> RANGE_FULL, 0 : range -> RANGE_LIMITED
    if (!isColorSpaceFromCicp_ && !isGainmapDecode_ && !isPictureGainmap_) {
        colorSpaceInfo.range = gridInfo.colorRangeFlag == FULL_RANGE_FLAG ? RANGE_FULL : RANGE_LIMITED;
        IMAGE_LOGD("HwSetColorSpaceData gridInfo range : %{public}d", gridInfo.colorRangeFlag);
    }
    std::vector<uint8_t> colorSpaceInfoVec;
    auto ret = MetadataManager::ConvertMetadataToVec(colorSpaceInfo, colorSpaceInfoVec);
    if (ret != GSERROR_OK) {
        return ret;
    }
    IMAGE_LOGD("ColorSpace, ColorPrimaries:%{public}d, TransFunc:%{public}d, Matrix:%{public}d, Range:%{public}d",
        colorSpaceInfo.primaries, colorSpaceInfo.transfunc,
        colorSpaceInfo.matrix, colorSpaceInfo.range);
    return buffer->SetMetadata(ATTRKEY_COLORSPACE_INFO, colorSpaceInfoVec);
}

static bool IsSupportHardwareDecode(const GridInfo &gridInfo)
{
    if (!ImageSystemProperties::GetHeifHardwareDecodeEnabled()) {
        return false;
    }
    return gridInfo.tileWidth >= HEIF_HARDWARE_TILE_MIN_DIM &&
           gridInfo.tileHeight >= HEIF_HARDWARE_TILE_MIN_DIM &&
           gridInfo.tileWidth <= HEIF_HARDWARE_TILE_MAX_DIM &&
           gridInfo.tileHeight <= HEIF_HARDWARE_TILE_MAX_DIM &&
           gridInfo.displayWidth >= HEIF_HARDWARE_DISPLAY_MIN_DIM &&
           gridInfo.displayHeight >= HEIF_HARDWARE_DISPLAY_MIN_DIM;
}

bool HeifDecoderImpl::decode(HeifFrameInfo *frameInfo)
{
    ImageTrace trace("HeifDecoderImpl::decode");
    if (IsYuv444Source() || !IsSupportHardwareDecode(gridInfo_)) {
        return SwDecode();
    }
    sptr<SurfaceBuffer> hwBuffer;
    IMAGE_LOGD("heif hardware decode sapmpleSize:%{public}d", sampleSize_);
    bool decodeSuccess = HwDecodeImage(primaryImage_, gridInfo_, &hwBuffer, true);
    if (hwBuffer && decodeSuccess) {
        ImageUtils::DumpDataIfDumpEnabled(reinterpret_cast<const char *>(hwBuffer->GetVirAddr()),
            hwBuffer->GetSize(), "heif_hardware_decode", IMAGE_ID);
    } else if (sampleSize_ != DEFAULT_SCALE_SIZE) {
        return false;
    } else {
        return SwDecode();
    }

    bool hwApplyAlphaImageRes = HwApplyAlphaImage(primaryImage_, dstMemory_, dstRowStride_);
    if (!hwApplyAlphaImageRes && sampleSize_ == DEFAULT_SAMPLE_SIZE) {
        SwApplyAlphaImage(primaryImage_, dstMemory_, dstRowStride_);
    }
    if (hwBuffer && (hwBuffer->GetUsage() & BUFFER_USAGE_MEM_MMZ_CACHE)) {
        GSError err = hwBuffer->InvalidateCache();
        if (err != GSERROR_OK) {
            IMAGE_LOGE("InvalidateCache failed, GSError=%{public}d", err);
        }
    }
    return true;
}

static bool IsYuv444Stream(const std::shared_ptr<HeifImage> &image)
{
    if (image == nullptr) {
        return false;
    }
    int bitDepth = image->GetLumaBitNum();
    return image->GetDefaultPixelFormat() == HeifPixelFormat::YUV444 &&
        (bitDepth == LUMA_8_BIT || bitDepth == LUMA_10_BIT);
}

bool HeifDecoderImpl::SwDecode(bool isSharedMemory, uint32_t index, bool isAnimationDecode)
{
    std::shared_ptr<HeifImage> decodeImage = isAnimationDecode ? animationImage_ : primaryImage_;
    bool isYuv444 = IsYuv444Stream(decodeImage);
    if (isAnimationDecode && isYuv444) {
        IMAGE_LOGE("heifs animation with yuv444 frames is not supported");
        return false;
    }

    HevcSoftDecodeParam param {
            gridInfo_, Media::PixelFormat::UNKNOWN, outPixelFormat_,
            dstMemory_, 0,
            static_cast<uint32_t>(dstRowStride_), dstHwBuffer_,
            isSharedMemory, nullptr, static_cast<uint32_t>(dstRowStride_)
    };
    if (isYuv444) {
        IMAGE_LOGD("yuv444 sw decode contract: outFmt%{public}d dstBuffer%{public}p dstStride%{public}u "
            "hwBuffer%{public}p", static_cast<int32_t>(outPixelFormat_), dstMemory_,
            static_cast<uint32_t>(dstRowStride_), dstHwBuffer_);
    }
    if (isAnimationDecode) {
        CHECK_ERROR_RETURN_RET_LOG(!animationImage_, false, "image sequence info is nullptr.");
        param.index = index;
        CHECK_ERROR_RETURN_RET(!SwDecodeImage(animationImage_, param, gridInfo_, false), false);
    } else {
        bool isNoPrimaryImageHeifs = animationImage_ && animationImage_->IsPrimaryImage();
        param.index = 0;
        CHECK_ERROR_RETURN_RET(!SwDecodeImage(primaryImage_, param, gridInfo_, !isNoPrimaryImageHeifs), false);
        SwApplyAlphaImage(primaryImage_, dstMemory_, dstRowStride_);
    }
    if (dstHwBuffer_ && (dstHwBuffer_->GetUsage() & BUFFER_USAGE_MEM_MMZ_CACHE)) {
        GSError err = dstHwBuffer_->Map();
        if (err != GSERROR_OK) {
            IMAGE_LOGE("SurfaceBuffer Map failed, GSError=%{public}d", err);
            return true;
        }
        err = dstHwBuffer_->FlushCache();
        if (err != GSERROR_OK) {
            IMAGE_LOGE("FlushCache failed, GSError=%{public}d", err);
        }
    }
    return true;
}

bool HeifDecoderImpl::DoDecodeAuxiliaryImage(std::shared_ptr<HeifImage> &auxiliaryImage, GridInfo &auxiliaryGridInfo,
                                             uint8_t *auxiliaryDstMemory, size_t auxiliaryDstRowStride)
{
    sptr<SurfaceBuffer> hwBuffer;
    bool decodeRes = HwDecodeImage(auxiliaryImage, auxiliaryGridInfo, &hwBuffer, false);
    if (!decodeRes && sampleSize_ != DEFAULT_SCALE_SIZE) {
        return false;
    }
    if (!decodeRes) {
        bool swdecodeRes = SwDecodeAuxiliaryImage(auxiliaryImage, auxiliaryGridInfo, auxiliaryDstMemory);
        if (!swdecodeRes) {
            IMAGE_LOGE("HeifDecoderImpl::SwDecodeAuxiliaryImage failed too");
            return false;
        }
        return true;
    }
    return true;
}

bool HeifDecoderImpl::decodeGainmap()
{
    ImageTrace trace("HeifDecoderImpl::decodeGainmap");
    return DoDecodeAuxiliaryImage(gainmapImage_, gainmapGridInfo_, gainmapDstMemory_, gainmapDstRowStride_);
}

bool HeifDecoderImpl::decodeAuxiliaryMap()
{
    ImageTrace trace("HeifDecoderImpl::decodeAuxiliaryMap");
    if (auxiliaryImage_ != nullptr && parser_ != nullptr &&
        parser_->GetItemType(auxiliaryImage_->GetItemId()) == "mime") {
        return HwDecodeMimeImage(auxiliaryImage_);
    }
    return DoDecodeAuxiliaryImage(auxiliaryImage_, auxiliaryGridInfo_, auxiliaryDstMemory_, auxiliaryDstRowStride_);
}

bool HeifDecoderImpl::IsRegionDecode()
{
    CHECK_ERROR_RETURN_RET(!primaryImage_, false);
    std::shared_ptr<HeifImage> alphaImage = primaryImage_->GetAlphaImage();
    if (regionInfo_.colCount > 0 && regionInfo_.rowCount > 0 && alphaImage == nullptr && !IsGainmapGrid()) {
        return true;
    }
    return false;
}

void HeifDecoderImpl::AllocateHwOutputBuffer(sptr<SurfaceBuffer> &hwBuffer, bool isPrimary)
{
    //hardware decode buffer.
    if (isPrimary) {
        hwBuffer = sptr<SurfaceBuffer>(dstHwBuffer_);
    } else if (isGainmapDecode_) {
        hwBuffer = sptr<SurfaceBuffer>(gainMapDstHwbuffer_);
    } else if (isAuxiliaryDecode_) {
        hwBuffer = sptr<SurfaceBuffer>(auxiliaryDstHwbuffer_);
    }
}

bool HeifDecoderImpl::HwDecodeImage(std::shared_ptr<HeifImage> &image, GridInfo &gridInfo,
    sptr<SurfaceBuffer> *outBuffer, bool isPrimary, uint32_t recursionCount)
{
    bool cond = (outPixelFormat_ == PixelFormat::UNKNOWN);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "unknown pixel type: %{public}d", outPixelFormat_);

    cond = (image == nullptr || outBuffer == nullptr);
    CHECK_ERROR_RETURN_RET(cond, false);

    std::string imageType = parser_->GetItemType(image->GetItemId());
    if (imageType == "iden") {
        bool res = HwDecodeIdenImage(image, gridInfo, outBuffer, isPrimary, recursionCount);
        return res;
    }

    GraphicPixelFormat inPixelFormat = GetInPixelFormat(image);
    sptr<SurfaceBuffer> hwBuffer;
    AllocateHwOutputBuffer(hwBuffer, isPrimary);
    CHECK_ERROR_RETURN_RET_LOG(!hwBuffer, false, "decode AllocateOutputBuffer return null");
    if (IsDirectYUVDecode()) {
        inPixelFormat = static_cast<GraphicPixelFormat>(hwBuffer->GetFormat());
    }
    bool res = false;
    IMAGE_LOGI("HeifDecoderImpl::DecodeImage width: %{public}d, height: %{public}d, imageType: %{public}s,"
        "inPixelFormat: %{public}d", gridInfo.displayWidth, gridInfo.displayHeight, imageType.c_str(), inPixelFormat);
    if (imageType == "grid") {
        gridInfo.enableGrid = true;
        res = HwDecodeGrids(image, gridInfo, hwBuffer);
    } else if (imageType == "hvc1") {
        gridInfo.enableGrid = false;
        res = HwDecodeSingleImage(image, gridInfo, hwBuffer);
    }
    if (res) {
        *outBuffer = hwBuffer;
    }
    return res;
}

bool HeifDecoderImpl::DoRegionDecodeForUnpacked(std::vector<std::shared_ptr<HeifImage>> tileImages,
    uint32_t decodeIndex, std::vector<std::vector<uint8_t>> &unPackedInput, std::shared_ptr<HeifImage> &tileImage)
{
    for (uint32_t indexRow = 0; indexRow < regionInfo_.rowCount; indexRow++) {
        for (uint32_t indexCol = 0; indexCol < regionInfo_.colCount; indexCol++) {
            size_t tileIndex = static_cast<size_t>(indexRow) * gridInfo_.cols + decodeIndex + indexCol;
            if (tileIndex >= tileImages.size() || tileImages[tileIndex] == nullptr) {
                IMAGE_LOGE("region decode tile index %{public}zu out of range, tile count %{public}zu",
                    tileIndex, tileImages.size());
                return false;
            }
            tileImage = tileImages[tileIndex];
            auto &tileInput = unPackedInput[indexCol + indexRow * regionInfo_.colCount + 1];
            heif_error err = parser_->GetItemData(tileImage->GetItemId(), &tileInput, heif_no_header);
            CHECK_ERROR_RETURN_RET_LOG(err != heif_error_ok, false,
                "get region tile data failed: %{public}d", err);
            CHECK_ERROR_RETURN_RET(!ProcessChunkHead(tileInput.data(), tileInput.size()), false);
        }
    }
    return true;
}

bool HeifDecoderImpl::HwRegionDecodeForUnPacked(std::vector<std::shared_ptr<HeifImage>> tileImages,
    std::vector<std::vector<uint8_t>> &unPackedInput, size_t gridCount)
{
    unPackedInput.resize(regionInfo_.colCount * regionInfo_.rowCount + 1);
    uint32_t rowIndex = regionInfo_.top / gridInfo_.tileHeight;
    uint32_t colIndex = regionInfo_.left / gridInfo_.tileWidth;
    uint32_t decodeIndex = rowIndex * gridInfo_.cols + colIndex;
    for (uint32_t index = 0; index < gridCount; ++index) {
        std::shared_ptr<HeifImage> &tileImage = tileImages[index];
        if (index == 0) {
            heif_error err = parser_->GetItemData(tileImage->GetItemId(), &unPackedInput[index], heif_only_header);
            CHECK_ERROR_RETURN_RET_LOG(err != heif_error_ok, false, "get hvcc header failed: %{public}d", err);
            CHECK_ERROR_RETURN_RET(!ProcessChunkHead(unPackedInput[index].data(), unPackedInput[index].size()), false);
        }
        if (index == decodeIndex) {
            CHECK_ERROR_RETURN_RET(!DoRegionDecodeForUnpacked(tileImages, decodeIndex, unPackedInput, tileImage),
                false);
        }
    }
    return true;
}

bool HeifDecoderImpl::HwPrepareUnPackedInput(std::vector<std::shared_ptr<HeifImage>> tileImages,
    std::vector<std::vector<uint8_t>> &unPackedInput, size_t gridCount)
{
    unPackedInput.resize(gridCount + 1);
    for (size_t index = 0; index < gridCount; ++index) {
        std::shared_ptr<HeifImage> &tileImage = tileImages[index];
        if (index == 0) {
            // get hvcc header
            heif_error err = parser_->GetItemData(tileImage->GetItemId(), &unPackedInput[index], heif_only_header);
            CHECK_ERROR_RETURN_RET_LOG(err != heif_error_ok, false, "get hvcc header failed: %{public}d", err);
            CHECK_ERROR_RETURN_RET(!ProcessChunkHead(unPackedInput[index].data(), unPackedInput[index].size()), false);
        }
        heif_error tileErr = parser_->GetItemData(tileImage->GetItemId(), &unPackedInput[index + 1], heif_no_header);
        CHECK_ERROR_RETURN_RET_LOG(tileErr != heif_error_ok, false, "get tile data failed: %{public}d", tileErr);
        CHECK_ERROR_RETURN_RET(!ProcessChunkHead(unPackedInput[index + 1].data(), unPackedInput[index + 1].size()),
            false);
    }
    return true;
}

bool HeifDecoderImpl::PrepareInput(std::vector<std::shared_ptr<HeifImage>> tileImages,
    std::vector<std::vector<uint8_t>> &inputs, size_t gridCount)
{
    if (IsRegionDecode()) {
        return HwRegionDecodeForUnPacked(tileImages, inputs, gridCount);
    }
    return HwPrepareUnPackedInput(tileImages, inputs, gridCount);
}

void HeifDecoderImpl::SetHwDecodeInfo(GridInfo &gridInfo,
    OHOS::HDI::Codec::Image::V2_1::CodecHeifDecInfo &heifDecodeInfo)
{
    if (IsRegionDecode() && !isGainmapDecode_) {
        gridInfo.displayWidth = regionInfo_.colCount * gridInfo.tileWidth;
        gridInfo.displayHeight = regionInfo_.rowCount * gridInfo.tileHeight;
        gridInfo.cols = regionInfo_.colCount;
        gridInfo.rows = regionInfo_.rowCount;
    }
    OHOS::HDI::Codec::Image::V2_1::GridInfo hwGridInfo = {
        gridInfo.displayWidth,
        gridInfo.displayHeight,
        gridInfo.enableGrid,
        gridInfo.cols,
        gridInfo.rows,
        gridInfo.tileWidth,
        gridInfo.tileHeight,
    };

    heifDecodeInfo = {
        .gridInfo = hwGridInfo,
        .sampleSize = sampleSize_,
    };
}

bool HeifDecoderImpl::IsGridCountMatched(const GridInfo &gridInfo, size_t gridCount)
{
    size_t expectedGridCount = 0;
    bool overflow = __builtin_mul_overflow(static_cast<size_t>(gridInfo.cols),
        static_cast<size_t>(gridInfo.rows), &expectedGridCount);
    return !overflow && gridCount == expectedGridCount;
}

bool HeifDecoderImpl::HwDecodeGrids(std::shared_ptr<HeifImage> &image,
    GridInfo &gridInfo, sptr<SurfaceBuffer> &hwBuffer)
{
    bool cond = image == nullptr;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "HeifDecoderImpl::DecodeGrids image is nullptr");
    parser_->ResetIlocReadDataSize();
    std::vector<std::shared_ptr<HeifImage>> tileImages;
    parser_->GetTileImages(image->GetItemId(), tileImages);
    cond = tileImages.empty();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "grid image has no tile image");
    size_t gridCount = tileImages.size();
    cond = !IsGridCountMatched(gridInfo, gridCount);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "grid count not equal actual decode quantity");
    std::vector<std::vector<uint8_t>> inputs;
    cond = !PrepareInput(tileImages, inputs, gridCount);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "prepare grid input failed");
    GridInfo tempGridInfo = gridInfo;
    std::vector<sptr<Ashmem>> hwInputs;
    if (!copyToAshmem(inputs, hwInputs)) {
        return false;
    }
    auto ret = HwSetColorSpaceData(hwBuffer, gridInfo);
    CHECK_ERROR_RETURN_RET_LOG(ret != GSERROR_OK, false,
        "SetColorSpaceInfo GetMetadata failed, return value is %{public}d", ret);
    OHOS::HDI::Codec::Image::V2_1::CodecHeifDecInfo heifDecodeInfo;
    SetHwDecodeInfo(gridInfo, heifDecodeInfo);
    auto output = sptr<HDI::Base::NativeBuffer>::MakeSptr(hwBuffer->GetBufferHandle());
    sptr<OHOS::HDI::Codec::Image::V2_1::ICodecImage> codec = GetCodecManager();
    CHECK_ERROR_RETURN_RET(codec == nullptr, false);
    int32_t result = codec->DoHeifDecode(hwInputs, output, heifDecodeInfo);
    if (result != SUCCESS) {
        IMAGE_LOGE("heif hw decoder return error: %{public}d, width: %{public}d, height: %{public}d,"
            " imageType: grid, inPixelFormat: %{public}d, colNum: %{public}d, rowNum: %{public}d,"
            " tileWidth: %{public}d, tileHeight: %{public}d, hvccLen: %{public}zu",
            result, gridInfo.displayWidth, gridInfo.displayHeight, hwBuffer->GetFormat(), gridInfo.cols,
            gridInfo.rows, gridInfo.tileWidth, gridInfo.tileHeight, inputs[0].size());
        SetHardwareDecodeErrMsg(gridInfo.tileWidth, gridInfo.tileHeight);
        if (IsRegionDecode()) {
            ReinitGridinfo(gridInfo, tempGridInfo);
        }
        return false;
    }
    ReinitGridinfo(gridInfo, tempGridInfo);
    regionInfo_ = {0, 0, 0, 0, 0, 0, 0, false};
    return true;
}

bool HeifDecoderImpl::HwDecodeIdenImage(std::shared_ptr<HeifImage> &image, GridInfo &gridInfo,
    sptr<SurfaceBuffer> *outBuffer, bool isPrimary, uint32_t recursionCount)
{
    bool cond = !image;
    CHECK_ERROR_RETURN_RET(cond, false);
    recursionCount++;
    cond = recursionCount > MAX_IDEN_RECURSION_COUNT;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "iden image recursion depth exceeds limit");
    IdChainGuard idChainGuard(activeIdenIds_, image->GetItemId());
    cond = idChainGuard.IsCyclic();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "cyclic iden reference: %{public}u", image->GetItemId());
    std::shared_ptr<HeifImage> idenImage;
    parser_->GetIdenImage(image->GetItemId(), idenImage);
    cond = idenImage == nullptr || idenImage == image;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "invalid iden image");
    return HwDecodeImage(idenImage, gridInfo, outBuffer, isPrimary, recursionCount);
}

bool HeifDecoderImpl::HwDecodeSingleImage(std::shared_ptr<HeifImage> &image,
    GridInfo &gridInfo, sptr<SurfaceBuffer> &hwBuffer)
{
    CHECK_ERROR_RETURN_RET_LOG(!image, false, "HeifDecoderImpl::DecodeSingleImage image is nullptr");
    std::vector<std::vector<uint8_t>> inputs(GRID_NUM_2);
    heif_error headerErr = parser_->GetItemData(image->GetItemId(), &inputs[0], heif_only_header);
    CHECK_ERROR_RETURN_RET_LOG(headerErr != heif_error_ok, false, "get hvcc header failed: %{public}d", headerErr);
    CHECK_ERROR_RETURN_RET(!ProcessChunkHead(inputs[0].data(), inputs[0].size()), false);
    heif_error dataErr = parser_->GetItemData(image->GetItemId(), &inputs[1], heif_no_header);
    CHECK_ERROR_RETURN_RET_LOG(dataErr != heif_error_ok, false, "get image data failed: %{public}d", dataErr);
    CHECK_ERROR_RETURN_RET(!ProcessChunkHead(inputs[1].data(), inputs[1].size()), false);
    std::vector<sptr<Ashmem>> hwInputs;
    if (!copyToAshmem(inputs, hwInputs)) {
        return false;
    }
    auto ret = HwSetColorSpaceData(hwBuffer, gridInfo);
    CHECK_ERROR_RETURN_RET_LOG(ret != GSERROR_OK, false,
        "SetColorSpaceInfo GetMetadata failed, return value is %{public}d", ret);
    OHOS::HDI::Codec::Image::V2_1::CodecHeifDecInfo heifDecodeInfo;
    SetHwDecodeInfo(gridInfo, heifDecodeInfo);
    auto output = sptr<HDI::Base::NativeBuffer>::MakeSptr(hwBuffer->GetBufferHandle());
    sptr<OHOS::HDI::Codec::Image::V2_1::ICodecImage> codec = GetCodecManager();
    CHECK_ERROR_RETURN_RET(codec == nullptr, false);
    int32_t result = codec->DoHeifDecode(hwInputs, output, heifDecodeInfo);
    if (result != SUCCESS) {
        IMAGE_LOGE("heif hw decoder return error: %{public}d, width: %{public}d, height: %{public}d,"
            " imageType: hvc1, inPixelFormat: %{public}d, colNum: %{public}d, rowNum: %{public}d,"
            " tileWidth: %{public}d, tileHeight: %{public}d, hvccLen: %{public}zu, dataLen: %{public}zu",
            result, gridInfo.displayWidth, gridInfo.displayHeight, hwBuffer->GetFormat(), gridInfo.cols,
            gridInfo.rows, gridInfo.tileWidth, gridInfo.tileHeight, inputs[0].size(), inputs[1].size());
        SetHardwareDecodeErrMsg(gridInfo.tileWidth, gridInfo.tileHeight);
        return false;
    }
    return true;
}

bool HeifDecoderImpl::HwDecodeMimeImage(std::shared_ptr<HeifImage> &image)
{
    CHECK_ERROR_RETURN_RET_LOG(!image, false, "HeifDecoderImpl::DecodeSingleImage image is nullptr");
    std::vector<uint8_t> inputs;
    heif_error err = parser_->GetItemData(image->GetItemId(), &inputs, heif_only_header);
    CHECK_ERROR_RETURN_RET_LOG(err != heif_error_ok, false, "get mime image data failed: %{public}d", err);
    CHECK_ERROR_RETURN_RET(!ProcessChunkHead(inputs.data(), inputs.size()), false);

    bool invalidAuxiliaryDst = auxiliaryDstMemory_ == nullptr || auxiliaryDstMemorySize_ == 0 || inputs.size() == 0;
    CHECK_ERROR_RETURN_RET_LOG(invalidAuxiliaryDst, false,
        "%{public}s: params fail auxiliaryDstMemorySize_ is %{public}zu, input size is %{public}zu",
        __func__, auxiliaryDstMemorySize_, inputs.size());
    CHECK_ERROR_RETURN_RET_LOG(memcpy_s(auxiliaryDstMemory_, auxiliaryDstMemorySize_, inputs.data(),
        inputs.size()) != EOK, false,
        "%{public}s: memcpy failed, auxiliaryDstMemorySize_ is %{public}zu, input size is %{public}zu",
        __func__, auxiliaryDstMemorySize_, inputs.size());
    return true;
}

bool HeifDecoderImpl::SwDecodeImage(std::shared_ptr<HeifImage> &image, HevcSoftDecodeParam &param,
    GridInfo &gridInfo, bool isPrimary)
{
    ImageFuncTimer imageFuncTime("HeifDecoderImpl::%s, desiredpixelformat: %d", __func__, outPixelFormat_);
    CHECK_ERROR_RETURN_RET_LOG(outPixelFormat_ == PixelFormat::UNKNOWN, false,
        "unknown pixel type: %{public}d", outPixelFormat_);
    CHECK_ERROR_RETURN_RET(!image, false);

    if (!isPrimary && IsHeifsImage()) {
        IMAGE_LOGI("SwDecodeImage image is heifs image.");
        return SwDecodeHeifsImage(param.index, param);
    }

    std::string imageType = parser_->GetItemType(image->GetItemId());
    if (imageType == "iden") {
        return SwDecodeIdenImage(image, param, gridInfo, isPrimary);
    }

    bool res = false;
    if (imageType == "grid") {
        param.gridInfo.enableGrid = true;
        gridInfo.enableGrid = true;
        res = SwDecodeGrids(image, param);
    } else if (imageType == "hvc1") {
        param.gridInfo.enableGrid = false;
        gridInfo.enableGrid = false;
        res = SwDecodeSingleImage(image, param);
    }
    return res;
}

bool HeifDecoderImpl::DoSwRegionDecode(std::vector<std::shared_ptr<HeifImage>> tileImages,
    std::vector<std::vector<uint8_t>> &inputs, std::shared_ptr<HeifImage> &tileImage, uint32_t decodeIndex)
{
    for (uint32_t indexRow = 0; indexRow < regionInfo_.rowCount; indexRow++) {
        for (uint32_t indexCol = 0; indexCol < regionInfo_.colCount; indexCol++) {
            size_t tileIndex = static_cast<size_t>(indexRow) * gridInfo_.cols + decodeIndex + indexCol;
            if (tileIndex >= tileImages.size() || tileImages[tileIndex] == nullptr) {
                IMAGE_LOGE("region decode tile index %{public}zu out of range, tile count %{public}zu",
                    tileIndex, tileImages.size());
                return false;
            }
            tileImage = tileImages[tileIndex];
            auto &tileInput = inputs[indexCol + indexRow * regionInfo_.colCount];
            heif_error err = parser_->GetItemData(tileImage->GetItemId(), &tileInput,
                indexCol + indexRow * regionInfo_.colCount == 0 ? heif_header_data : heif_no_header);
            CHECK_ERROR_RETURN_RET_LOG(err != heif_error_ok, false,
                "get region tile data failed: %{public}d", err);
            CHECK_ERROR_RETURN_RET(!ProcessChunkHead(tileInput.data(), tileInput.size()), false);
        }
    }
    return true;
}

bool HeifDecoderImpl::SwRegionDecode(std::vector<std::shared_ptr<HeifImage>> tileImages,
    std::vector<std::vector<uint8_t>> &inputs, size_t numGrid)
{
    inputs.resize(regionInfo_.colCount * regionInfo_.rowCount);
    uint32_t rowIndex = regionInfo_.top / gridInfo_.tileHeight;
    uint32_t colIndex = regionInfo_.left / gridInfo_.tileWidth;
    uint32_t decodeIndex = rowIndex * gridInfo_.cols + colIndex;
    for (uint32_t index = 0; index < numGrid; ++index) {
        std::shared_ptr<HeifImage> &tileImage = tileImages[index];
        if (index == decodeIndex) {
            CHECK_ERROR_RETURN_RET(!DoSwRegionDecode(tileImages, inputs, tileImage, decodeIndex), false);
        }
    }
    return true;
}

bool HeifDecoderImpl::SwDecodeGrids(std::shared_ptr<HeifImage> &image, HevcSoftDecodeParam &param)
{
    // Load() first, then check the resolved entry point.
    ExtDecodeFuncs extFuncs;
    bool cond = !GetExtDecodeFuncs(extManager_, extFuncs) || extFuncs.hevcDecode == nullptr;
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = param.dstBuffer == nullptr || param.dstStride == 0;
    CHECK_ERROR_RETURN_RET(cond, false);
    parser_->ResetIlocReadDataSize();
    std::vector<std::shared_ptr<HeifImage>> tileImages;
    parser_->GetTileImages(image->GetItemId(), tileImages);
    cond = tileImages.empty();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "grid image has no tile image");
    size_t numGrid = tileImages.size();
    cond = !IsGridCountMatched(param.gridInfo, numGrid);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "grid count not equal actual decode quantity");
    size_t inputsize = 0;
    std::vector<std::vector<uint8_t>> inputs;
    if (IsRegionDecode()) {
        cond = !SwRegionDecode(tileImages, inputs, numGrid);
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "prepare sw grid input failed");
    } else {
        inputs.resize(numGrid);
        for (size_t index = 0; index < numGrid; ++index) {
            std::shared_ptr<HeifImage> &tileImage = tileImages[index];
            heif_error err = parser_->GetItemData(tileImage->GetItemId(),
                &inputs[index], index == 0 ? heif_header_data : heif_no_header);
            CHECK_ERROR_RETURN_RET_LOG(err != heif_error_ok, false, "get tile data failed: %{public}d", err);
            CHECK_ERROR_RETURN_RET(!ProcessChunkHead(inputs[index].data(), inputs[index].size()), false);
            inputsize += inputs[index].size();
        }
    }
    if (IsRegionDecode()) {
        param.gridInfo.cols = regionInfo_.colCount;
        param.gridInfo.rows = regionInfo_.rowCount;
        param.gridInfo.displayWidth = regionInfo_.colCount * gridInfo_.tileWidth;
        param.gridInfo.displayHeight = regionInfo_.rowCount * gridInfo_.tileHeight;
        if (param.isSharedMemory) {
            param.gridInfo.displayWidth = regionInfo_.colCount *
                gridInfo_.tileWidth - regionInfo_.widthPadding;
            param.gridInfo.displayHeight = regionInfo_.rowCount *
                gridInfo_.tileHeight - regionInfo_.heightPadding;
        }
    }

    int32_t retCode = extFuncs.hevcDecode(inputs, param);
    cond = retCode != 0;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "SwDecodeGrids decode failed: %{public}d", retCode);
    return true;
}

bool HeifDecoderImpl::SwDecodeIdenImage(std::shared_ptr<HeifImage> &image,
    HevcSoftDecodeParam &param, GridInfo &gridInfo, bool isPrimary)
{
    bool cond = !image;
    CHECK_ERROR_RETURN_RET(cond, false);
    param.recursionCount++;
    cond = param.recursionCount > MAX_IDEN_RECURSION_COUNT;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "iden image recursion depth exceeds limit");
    IdChainGuard idChainGuard(activeIdenIds_, image->GetItemId());
    cond = idChainGuard.IsCyclic();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "cyclic iden reference: %{public}u", image->GetItemId());
    std::shared_ptr<HeifImage> idenImage;
    parser_->GetIdenImage(image->GetItemId(), idenImage);
    cond = idenImage == nullptr || idenImage == image;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "invalid iden image");
    return SwDecodeImage(idenImage, param, gridInfo, isPrimary);
}

bool HeifDecoderImpl::SwDecodeSingleImage(std::shared_ptr<HeifImage> &image, HevcSoftDecodeParam &param)
{
    ExtDecodeFuncs extFuncs;
    CHECK_ERROR_RETURN_RET(!GetExtDecodeFuncs(extManager_, extFuncs) || !extFuncs.hevcDecode, false);
    bool cond = (param.dstBuffer == nullptr || param.dstStride == 0);
    CHECK_ERROR_RETURN_RET(cond, false);
    std::vector<std::vector<uint8_t>> inputs(1);
    heif_error err = parser_->GetItemData(image->GetItemId(), &inputs[0], heif_header_data);
    CHECK_ERROR_RETURN_RET(err != heif_error_ok, false);
    CHECK_ERROR_RETURN_RET(!ProcessChunkHead(inputs[0].data(), inputs[0].size()), false);

    int32_t retCode = extFuncs.hevcDecode(inputs, param);
    CHECK_ERROR_RETURN_RET_LOG(retCode != 0, false, "SwDecodeSingleImage decode failed: %{public}d", retCode);
    return true;
}

bool HeifDecoderImpl::SwDecodeAuxiliaryImage(std::shared_ptr<HeifImage> &gainmapImage,
                                             GridInfo &gainmapGridInfo, uint8_t *auxiliaryDstMemory)
{
    ImageTrace trace("HeifDecoderImpl::SwdecodeGainmap");
    CHECK_ERROR_RETURN_RET(!gainmapImage, false);
    PixelFormat gainmapSrcFmt = GetDecodeHeifFormat(gainmapImage);
    if (gainmapSrcFmt == PixelFormat::UNKNOWN) {
        IMAGE_LOGE("HDR-IMAGE Unsupported gainmap default DstFmt");
        return false;
    }
    sptr<SurfaceBuffer> output;
    if (gainmapSrcFmt == PixelFormat::YUV_400) {
        if (ImageUtils::IsYuvFormat(outPixelFormat_)) {
            if (isGainmapDecode_) {
                output = sptr<SurfaceBuffer>(gainMapDstHwbuffer_);
            } else if (isAuxiliaryDecode_) {
                output = sptr<SurfaceBuffer>(auxiliaryDstHwbuffer_);
            }
            CHECK_ERROR_RETURN_RET_LOG(!output, false,
                "YUV_400 gainmap requires dst hw buffer, isGainmapDecode:%{public}d", isGainmapDecode_);
        } else {
            uint32_t width = gainmapImage->GetOriginalWidth();
            uint32_t height = gainmapImage->GetOriginalHeight();
            CHECK_ERROR_RETURN_RET_LOG(width == 0 || height == 0 || width > MAX_HEIF_GAINMAP_DIM ||
                height > MAX_HEIF_GAINMAP_DIM, false,
                "invalid gainmap dim, w=%{public}u h=%{public}u", width, height);
            output = SurfaceBuffer::Create();
            BufferRequestConfig config = {
                .width = width,
                .height = height,
                .format = GRAPHIC_PIXEL_FMT_YCBCR_420_SP,
                .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA |
                    BUFFER_USAGE_MEM_MMZ_CACHE,
                .timeout = 0
            };
            GSError ret = output->Alloc(config);
            bool cond = ret != GSERROR_OK;
            CHECK_ERROR_RETURN_RET_LOG(cond, false, "output->alloc(config)faild, GSError=%{public}d", ret);
        }
    }
    if (!DoSwDecodeAuxiliaryImage(gainmapImage, gainmapGridInfo, output, auxiliaryDstMemory)) {
        IMAGE_LOGE("HDR-IMAGE SwDecodeGainmap failed");
        return false;
    }
    return true;
}

Media::PixelFormat GetDecodeHeifFormat(std::shared_ptr<HeifImage> &heifImage)
{
    CHECK_ERROR_RETURN_RET(!heifImage, PixelFormat::UNKNOWN);
    switch (heifImage->GetDefaultPixelFormat()) {
        case  HeifPixelFormat::MONOCHROME:
            return PixelFormat::YUV_400;
        case HeifPixelFormat::YUV420:
            return PixelFormat::NV12;
        default:
            return PixelFormat::UNKNOWN;
    }
    return PixelFormat::UNKNOWN;
}

bool HeifDecoderImpl::DoSwDecodeAuxiliaryImage(std::shared_ptr<HeifImage> &gainmapImage, GridInfo &gainmapgridInfo,
    sptr<SurfaceBuffer> &output, uint8_t *auxiliaryDstMemory)
{
    PixelFormat gainmapSrcFmt = GetDecodeHeifFormat(gainmapImage);
    if (gainmapSrcFmt == PixelFormat::UNKNOWN) {
        IMAGE_LOGE("HDR-IMAGE Unsupported gainmap default DstFmt");
        return false;
    }
    PixelFormat gainmapDstFmt = ImageUtils::IsYuvFormat(outPixelFormat_)
        ? outPixelFormat_ : PixelFormat::RGBA_8888;
    uint32_t gainmapRowStride = isGainmapDecode_ ?
        static_cast<uint32_t>(gainmapDstRowStride_) : static_cast<uint32_t>(auxiliaryDstRowStride_);

    uint32_t gainmapStride;
    uint32_t gainmapMemorySize;
    void *nativeBuffer = nullptr;
    if (output != nullptr) {
        OH_NativeBuffer_Planes *dataPlanesInfo = nullptr;
        output->GetPlanesInfo((void **)&dataPlanesInfo);
        bool cond = (dataPlanesInfo == nullptr);
        CHECK_ERROR_RETURN_RET_LOG(cond, false, "failed to get src buffer planes info.");
        nativeBuffer = output.GetRefPtr();
        int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
        if (err != OHOS::GSERROR_OK) {
            return false;
        }
        gainmapStride = static_cast<uint32_t>(output->GetStride());
        gainmapMemorySize = gainmapStride * static_cast<uint32_t>(output->GetHeight());
    } else {
        gainmapStride = gainmapRowStride;
        gainmapMemorySize = 0;
    }

    void *hwBuffer = isGainmapDecode_ ? static_cast<void *>(gainMapDstHwbuffer_) :
        (isAuxiliaryDecode_ ? static_cast<void *>(auxiliaryDstHwbuffer_) : nullptr);
    HevcSoftDecodeParam gainmapParam {
        gainmapgridInfo, gainmapSrcFmt, gainmapDstFmt,
        auxiliaryDstMemory, gainmapMemorySize,
        gainmapStride, hwBuffer, false, static_cast<void *>(nativeBuffer), gainmapRowStride
    };
    if (!SwDecodeImage(gainmapImage, gainmapParam, gainmapgridInfo, false)) {
        if (nativeBuffer != nullptr) {
            ImageUtils::SurfaceBuffer_Unreference(nativeBuffer);
        }
        IMAGE_LOGE("HDR-IMAGE SwDecodeImage failed");
        return false;
    }
    if (nativeBuffer != nullptr) {
        ImageUtils::SurfaceBuffer_Unreference(nativeBuffer);
    }
    return true;
}

static bool IsEmptyBuffer(uint8_t *buffer, uint32_t width, uint32_t height, uint32_t bpp, uint32_t rowStride)
{
    bool cond = buffer == nullptr;
    CHECK_ERROR_RETURN_RET(cond, true);
    uint8_t *bufferRowStart = buffer;
    uint32_t rowBytes = width * bpp;
    for (uint32_t row = 0; row < height; ++row) {
        for (uint32_t col = 0; col < rowBytes; ++col) {
            if (bufferRowStart[col] != 0) {
                return false;
            }
        }
        bufferRowStart += rowStride;
    }
    return true;
}

static bool FillAlphaChannel(std::shared_ptr<HeifImage> &masterImage, uint8_t *alphaMemory,
                             size_t alphaStride, uint8_t *dstMemory, size_t dstRowStride)
{
    CHECK_ERROR_RETURN_RET(!masterImage, false);
    uint8_t *alphaRowStart = alphaMemory;
    uint8_t *dstRowStart = dstMemory;
    uint32_t width = masterImage->GetOriginalWidth();
    uint32_t height = masterImage->GetOriginalHeight();
    bool cond = IsEmptyBuffer(reinterpret_cast<uint8_t*>(alphaMemory), width, height, 1, alphaStride);
    CHECK_ERROR_RETURN_RET(cond, false);

    for (uint32_t row = 0; row < height; ++row) {
        uint8_t *dstPixel = dstRowStart;
        for (uint32_t col = 0; col < width; ++col) {
            uint32_t alphaVal = static_cast<uint32_t>(alphaRowStart[col]);
            dstPixel[PIXEL_OFFSET_0] = static_cast<uint8_t>(alphaVal * dstPixel[PIXEL_OFFSET_0] / MAX_ALPHA);
            dstPixel[PIXEL_OFFSET_1] = static_cast<uint8_t>(alphaVal * dstPixel[PIXEL_OFFSET_1] / MAX_ALPHA);
            dstPixel[PIXEL_OFFSET_2] = static_cast<uint8_t>(alphaVal * dstPixel[PIXEL_OFFSET_2] / MAX_ALPHA);
            dstPixel[PIXEL_OFFSET_3] = static_cast<uint8_t>(alphaVal);
            dstPixel += PIXEL_SIZE_4;
        }
        alphaRowStart += alphaStride;
        dstRowStart += dstRowStride;
    }
    return true;
}

static bool IsValidAlphaImage(std::shared_ptr<HeifImage> &masterImage, std::shared_ptr<HeifImage> &alphaImage,
                              PixelFormat dstPixFmt, bool isHardware)
{
    return alphaImage != nullptr && alphaImage != masterImage &&
        alphaImage->GetOriginalWidth() == masterImage->GetOriginalWidth() &&
        alphaImage->GetOriginalHeight() == masterImage->GetOriginalHeight() &&
        ((isHardware && alphaImage->GetDefaultPixelFormat() == HeifPixelFormat::YUV420) ||
        (!isHardware && (alphaImage->GetDefaultPixelFormat() == HeifPixelFormat::YUV420 ||
        alphaImage->GetDefaultPixelFormat() == HeifPixelFormat::MONOCHROME))) &&
        alphaImage->GetLumaBitNum() == LUMA_8_BIT &&
        (dstPixFmt == PixelFormat::RGBA_8888 || dstPixFmt == PixelFormat::BGRA_8888);
}

bool HeifDecoderImpl::HwApplyAlphaImage(std::shared_ptr<HeifImage> &masterImage,
                                        uint8_t *dstMemory, size_t dstRowStride)
{
    // check alpha image is available
    CHECK_ERROR_RETURN_RET(!masterImage || IsDirectYUVDecode(), false);
    std::shared_ptr<HeifImage> alphaImage = masterImage->GetAlphaImage();
    CHECK_ERROR_RETURN_RET(!IsValidAlphaImage(masterImage, alphaImage, outPixelFormat_, true), false);

    // decode alpha image
    GridInfo alphaGridInfo;
    sptr<SurfaceBuffer> hwBuffer;
    InitGridInfo(alphaImage, alphaGridInfo);
    bool decodeRes = HwDecodeImage(alphaImage, alphaGridInfo, &hwBuffer, false);
    CHECK_ERROR_RETURN_RET_LOG(!decodeRes, false, "hw decode alpha image failed");

    // merge alpha channel
    return FillAlphaChannel(masterImage, reinterpret_cast<uint8_t *>(hwBuffer->GetVirAddr()),
                            hwBuffer->GetStride(), dstMemory, dstRowStride);
}

bool HeifDecoderImpl::SwApplyAlphaImage(std::shared_ptr<HeifImage> &masterImage,
                                        uint8_t *dstMemory, size_t dstRowStride)
{
    // check alpha image is available
    CHECK_ERROR_RETURN_RET(!masterImage || IsDirectYUVDecode(), false);
    std::shared_ptr<HeifImage> alphaImage = masterImage->GetAlphaImage();
    CHECK_ERROR_RETURN_RET(!IsValidAlphaImage(masterImage, alphaImage, outPixelFormat_, false), false);

    GridInfo alphaGridInfo;
    InitGridInfo(alphaImage, alphaGridInfo);
    uint32_t tileSpanX = 0;
    uint32_t tileSpanY = 0;
    bool alphaGridOverflow = __builtin_mul_overflow(alphaGridInfo.cols, alphaGridInfo.tileWidth, &tileSpanX) ||
        __builtin_mul_overflow(alphaGridInfo.rows, alphaGridInfo.tileHeight, &tileSpanY);
    CHECK_ERROR_RETURN_RET_LOG(alphaGridOverflow, false,
        "Alpha image grid dimensions overflow: cols=%{public}u, tileWidth=%{public}u, "
        "rows=%{public}u, tileHeight=%{public}u",
        alphaGridInfo.cols, alphaGridInfo.tileWidth, alphaGridInfo.rows, alphaGridInfo.tileHeight);
    uint32_t alphaStride = (alphaGridInfo.displayWidth > tileSpanX)
        ? alphaGridInfo.displayWidth : tileSpanX;
    uint32_t alphaHeight = (alphaGridInfo.displayHeight > tileSpanY)
        ? alphaGridInfo.displayHeight : tileSpanY;
    uint32_t alphaMemorySize = 0;
    bool alphaMemoryOverflow = __builtin_mul_overflow(alphaStride, alphaHeight, &alphaMemorySize) ||
        alphaMemorySize == 0 || alphaStride > MAX_HEIF_GAINMAP_DIM || alphaHeight > MAX_HEIF_GAINMAP_DIM;
    CHECK_ERROR_RETURN_RET_LOG(alphaMemoryOverflow, false,
        "Alpha image dimensions invalid: stride=%{public}u, height=%{public}u", alphaStride, alphaHeight);
    PixelFormat alphaDstFmt = PixelFormat::ALPHA_8;
    // The dimensions come from the file, keep the allocation failure inside the decoder.
    std::unique_ptr<uint8_t[]> alphaMemory;
    try {
        alphaMemory = std::make_unique<uint8_t[]>(alphaMemorySize);
    } catch (const std::bad_alloc &) {
        IMAGE_LOGE("allocate alpha memory failed, size=%{public}u", alphaMemorySize);
        return false;
    }
    HevcSoftDecodeParam param {
        alphaGridInfo, Media::PixelFormat::UNKNOWN, alphaDstFmt,
        alphaMemory.get(), alphaMemorySize, alphaStride, nullptr, false, nullptr, alphaStride
    };
    bool decodeRes = SwDecodeImage(alphaImage, param, alphaGridInfo, false);
    bool cond = !decodeRes;
    CHECK_ERROR_RETURN_RET(cond, false);

    // merge alpha channel
    return FillAlphaChannel(masterImage, alphaMemory.get(), alphaStride, dstMemory, dstRowStride);
}

bool HeifDecoderImpl::ProcessChunkHead(uint8_t *data, size_t len)
{
    if (len < CHUNK_HEAD_SIZE) {
        return false;
    }
    size_t index = 0;
    while (index < len - CHUNK_HEAD_SIZE) {
        size_t chunkLen = (static_cast<uint32_t>(data[index]) << CHUNK_HEAD_SHIFT_24)
                | (static_cast<uint32_t>(data[index + CHUNK_HEAD_OFFSET_1]) << CHUNK_HEAD_SHIFT_16)
                | (static_cast<uint32_t>(data[index + CHUNK_HEAD_OFFSET_2]) << CHUNK_HEAD_SHIFT_8)
                | (static_cast<uint32_t>(data[index + CHUNK_HEAD_OFFSET_3]));
        data[index] = 0;
        data[index + CHUNK_HEAD_OFFSET_1] = 0;
        data[index + CHUNK_HEAD_OFFSET_2] = 0;
        data[index + CHUNK_HEAD_OFFSET_3] = 1;
        if (chunkLen > len - index - CHUNK_HEAD_SIZE) {
            break;
        }
        index += (chunkLen + CHUNK_HEAD_SIZE);
    }
    return true;
}

bool HeifDecoderImpl::IsHeifGainmapYuv400()
{
    CHECK_ERROR_RETURN_RET(!gainmapImage_, false);
    if (gainmapImage_->GetDefaultPixelFormat() != HeifPixelFormat::YUV420) {
        IMAGE_LOGD("heif gainmapImage is not YUV420");
        return true;
    }
    return false;
}

HeifPixelFormat HeifDecoderImpl::GetSourcePixelFormat() const
{
    return primaryImage_ ? primaryImage_->GetDefaultPixelFormat() : HeifPixelFormat::UNDEFINED;
}

bool HeifDecoderImpl::IsYuv444Source()
{
    return IsYuv444Stream(primaryImage_);
}

bool HeifDecoderImpl::IsYuv444TenBitSource()
{
    return IsYuv444Stream(primaryImage_) && primaryImage_->GetLumaBitNum() == LUMA_10_BIT;
}

bool HeifDecoderImpl::IsDirectYUVDecode()
{
    CHECK_ERROR_RETURN_RET(!dstHwBuffer_ || isGainmapDecode_, false);
    CHECK_ERROR_RETURN_RET(!primaryImage_, false);
    if (primaryImage_->GetLumaBitNum() == LUMA_10_BIT) {
        return outPixelFormat_ == Media::PixelFormat::YCRCB_P010 || outPixelFormat_ == Media::PixelFormat::YCBCR_P010;
    }
    return outPixelFormat_ == Media::PixelFormat::NV21 || outPixelFormat_ == Media::PixelFormat::NV12;
}

bool HeifDecoderImpl::decodeSequence(int frameIndex, HeifFrameInfo *frameInfo)
{
    // unimplemented
    return false;
}

bool HeifDecoderImpl::IsHeifHasAlphaImage()
{
    CHECK_ERROR_RETURN_RET(!primaryImage_, false);
    std::shared_ptr<HeifImage> alphaImage = primaryImage_->GetAlphaImage();
    CHECK_ERROR_RETURN_RET(!alphaImage, false);
    return true;
}

bool HeifDecoderImpl::IsHeifAlphaYuv400()
{
    CHECK_ERROR_RETURN_RET(!primaryImage_, false);
    std::shared_ptr<HeifImage> alphaImage = primaryImage_->GetAlphaImage();
    CHECK_ERROR_RETURN_RET(!alphaImage, false);
    if (alphaImage->GetDefaultPixelFormat() != HeifPixelFormat::YUV420) {
        IMAGE_LOGD("heif alphaImage is not YUV420");
        return true;
    }
    return false;
}

bool HeifDecoderImpl::IsGainmapDivisibleBySampleSize(uint32_t sampleSize)
{
    CHECK_ERROR_RETURN_RET(!gainmapImage_, true);
    return gainmapImage_->GetOriginalWidth() % sampleSize == 0 &&
        gainmapImage_->GetOriginalHeight() % sampleSize == 0;
}

int32_t HeifDecoderImpl::GetPrimaryLumaBitNum()
{
    CHECK_ERROR_RETURN_RET(!primaryImage_, 0);
    return primaryImage_->GetLumaBitNum();
}

bool HeifDecoderImpl::IsGainmapGrid()
{
    if (!regionInfo_.isGainmapImage) {
        return false;
    }
    bool invalidGainmapGrid = !parser_ || !gainmapImage_;
    CHECK_ERROR_RETURN_RET(invalidGainmapGrid, false);
    std::string imageType = parser_->GetItemType(gainmapImage_->GetItemId());
    if (imageType == "grid") {
        return true;
    }
    return false;
}

bool HeifDecoderImpl::IsHeifGainmapDivisibility(int32_t primaryDisplayWidth, int32_t primaryDisplayHeight)
{
    CHECK_ERROR_RETURN_RET(!gainmapImage_, true);
    CHECK_ERROR_RETURN_RET(gainmapGridInfo_.displayWidth == 0 || gainmapGridInfo_.displayHeight == 0, false);
    bool isMultiple = (primaryDisplayWidth % static_cast<int32_t>(gainmapGridInfo_.displayWidth) == 0 &&
        primaryDisplayHeight % static_cast<int32_t>(gainmapGridInfo_.displayHeight) == 0);
    if (isMultiple) {
        int divisorDisplayWidth = primaryDisplayWidth / static_cast<int32_t>(gainmapGridInfo_.displayWidth);
        int divisorDisplayHeight = primaryDisplayHeight / static_cast<int32_t>(gainmapGridInfo_.displayHeight);
        bool isValidDivisor = IS_VALID_GAINMAP_DIVISOR(divisorDisplayWidth) &&
            IS_VALID_GAINMAP_DIVISOR(divisorDisplayHeight);
        if (isValidDivisor) {
            return true;
        }
    }
    return false;
}

void HeifDecoderImpl::SetDecodeRegion(int32_t colCount, int32_t rowCount, int32_t left, int32_t top, size_t rowStride)
{
    CHECK_ERROR_RETURN_LOG(colCount <= 0 || rowCount <= 0,
        "SetDecodeRegion invalid colCount: %{public}d or rowCount: %{public}d", colCount, rowCount);
    regionInfo_.colCount = static_cast<uint32_t>(colCount);
    regionInfo_.rowCount = static_cast<uint32_t>(rowCount);
    regionInfo_.left = static_cast<uint32_t>(left);
    regionInfo_.top = static_cast<uint32_t>(top);
    regionInfo_.rowStride = rowStride;
}

void HeifDecoderImpl::SetPadding(int32_t widthPadding, int32_t heightPadding)
{
    regionInfo_.widthPadding = static_cast<uint32_t>(widthPadding);
    regionInfo_.heightPadding = static_cast<uint32_t>(heightPadding);
}

void HeifDecoderImpl::SetSampleFormat(uint32_t sampleSize, ColorManager::ColorSpaceName colorSpaceName,
    bool isColorSpaceFromCicp)
{
    sampleSize_ = sampleSize;
    colorSpaceName_ = colorSpaceName;
    isColorSpaceFromCicp_ = isColorSpaceFromCicp;
}

void HeifDecoderImpl::setDstBuffer(uint8_t *dstBuffer, size_t rowStride, void *context)
{
    // A previous gainmap or auxiliary decode may have released its full-size buffer. Drop the stale
    // observation pointers/flag before the next primary decode can select them.
    gainmapDstMemory_ = nullptr;
    gainmapDstRowStride_ = 0;
    gainMapDstHwbuffer_ = nullptr;
    isGainmapDecode_ = false;
    auxiliaryDstMemory_ = nullptr;
    auxiliaryDstMemorySize_ = 0;
    auxiliaryDstRowStride_ = 0;
    auxiliaryDstHwbuffer_ = nullptr;
    isAuxiliaryDecode_ = false;
    dstMemory_ = dstBuffer;
    if (primaryImage_ == nullptr || parser_ == nullptr) {
        dstRowStride_ = rowStride;
        dstHwBuffer_ = reinterpret_cast<SurfaceBuffer*>(context);
        return;
    }
    std::shared_ptr<HeifImage> alphaImage = primaryImage_->GetAlphaImage();
    std::string imageType = parser_->GetItemType(primaryImage_->GetItemId());
    if (regionInfo_.colCount > 0 && regionInfo_.rowCount > 0 && alphaImage == nullptr && imageType == "grid") {
        dstRowStride_ = regionInfo_.rowStride;
    } else {
        dstRowStride_ = rowStride;
    }
    dstHwBuffer_ = reinterpret_cast<SurfaceBuffer*>(context);
}

void HeifDecoderImpl::GetGainmapColorSpace(ColorManager::ColorSpaceName &gainmapColor)
{
    if (gainmapImageInfo_.hasNclxColor) {
        gainmapColor = ColorUtils::CicpToColorSpace(gainmapImageInfo_.nclxColor.colorPrimaries,
            gainmapImageInfo_.nclxColor.transferCharacteristics, gainmapImageInfo_.nclxColor.matrixCoefficients,
            gainmapImageInfo_.nclxColor.fullRangeFlag);
    }
}

void HeifDecoderImpl::setGainmapDstBuffer(uint8_t* dstBuffer, size_t rowStride, void *context)
{
    gainmapDstMemory_ = dstBuffer;
    gainmapDstRowStride_ = rowStride;
    regionInfo_.isGainmapImage = true;
    isGainmapDecode_ = true;
    isAuxiliaryDecode_ = false;
    gainMapDstHwbuffer_ = reinterpret_cast<SurfaceBuffer*>(context);
}

void HeifDecoderImpl::ClearGainmapDstBuffer()
{
    gainmapDstMemory_ = nullptr;
    gainmapDstRowStride_ = 0;
    gainMapDstHwbuffer_ = nullptr;
    isGainmapDecode_ = false;
}

void HeifDecoderImpl::setAuxiliaryDstBuffer(uint8_t* dstBuffer, size_t dstSize, size_t rowStride, void *context)
{
    auxiliaryDstMemory_ = dstBuffer;
    auxiliaryDstMemorySize_ = dstSize;
    auxiliaryDstRowStride_ = rowStride;
    isAuxiliaryDecode_ = true;
    isGainmapDecode_ = false;
    auxiliaryDstHwbuffer_ = reinterpret_cast<SurfaceBuffer*>(context);
    sampleSize_ = DEFAULT_SCALE_SIZE;
}

bool HeifDecoderImpl::getScanline(uint8_t *dst)
{
    // no need to implement
    return true;
}

size_t HeifDecoderImpl::skipScanlines(int count)
{
    // no need to implement
    return true;
}

bool HeifDecoderImpl::getImageInfo(HeifFrameInfo *frameInfo)
{
    if (frameInfo != nullptr) {
        *frameInfo = imageInfo_;
    }
    return true;
}

bool HeifDecoderImpl::getGainmapInfo(HeifFrameInfo* frameInfo)
{
    if (frameInfo != nullptr) {
        *frameInfo = gainmapImageInfo_;
    }
    return true;
}

bool HeifDecoderImpl::getAuxiliaryMapInfo(HeifFrameInfo* frameInfo)
{
    if (frameInfo != nullptr) {
        *frameInfo = auxiliaryImageInfo_;
    }
    return true;
}

bool HeifDecoderImpl::getTmapInfo(HeifFrameInfo* frameInfo)
{
    if (frameInfo != nullptr) {
        *frameInfo = tmapInfo_;
    }
    return true;
}

// Sets whether the color space is supported by the framework; called by ExtDecoder::CheckHdrType().
void HeifDecoderImpl::SetColorSpaceSupportFlag(bool supported)
{
    colorSpaceMatched_ = supported;
}

HeifImageHdrType HeifDecoderImpl::getHdrType()
{
    CHECK_ERROR_RETURN_RET(!primaryImage_, HeifImageHdrType::UNKNOWN);
    std::vector<uint8_t> uwaInfo = primaryImage_->GetUWAInfo();
    IMAGE_LOGD("HeifDecoderImpl::getHdrType ColorSpaceName enum: %{public}d, colorSpaceMatched_: %{public}s",
               colorSpaceName_, colorSpaceMatched_ ? "true" : "false");
    if (primaryImage_->GetLumaBitNum() == LUMA_10_BIT && (colorSpaceMatched_ ||
          (imageInfo_.hasNclxColor && imageInfo_.nclxColor.colorPrimaries == BT2020_PRIMARIES))) {
        return uwaInfo.empty() ? HeifImageHdrType::ISO_SINGLE : HeifImageHdrType::VIVID_SINGLE;
    }
    if (gainmapImage_ != nullptr) {
        return uwaInfo.empty() ? HeifImageHdrType::ISO_DUAL : HeifImageHdrType::VIVID_DUAL;
    }
    return HeifImageHdrType::UNKNOWN;
}

void HeifDecoderImpl::getVividMetadata(std::vector<uint8_t>& uwaInfo, std::vector<uint8_t>& displayInfo,
    std::vector<uint8_t>& lightInfo)
{
    CHECK_ERROR_RETURN(!primaryImage_);
    uwaInfo = primaryImage_->GetUWAInfo();
    displayInfo = primaryImage_->GetDisplayInfo();
    lightInfo = primaryImage_->GetLightInfo();
}

void HeifDecoderImpl::getFragmentMetadata(Media::Rect& fragmentMetadata)
{
    CHECK_ERROR_RETURN(!primaryImage_);
    HeifFragmentMetadata metadata = primaryImage_->GetFragmentMetadata();
    fragmentMetadata.width = static_cast<int32_t>(metadata.width);
    fragmentMetadata.height = static_cast<int32_t>(metadata.height);
    fragmentMetadata.left = static_cast<int32_t>(metadata.horizontalOffset);
    fragmentMetadata.top = static_cast<int32_t>(metadata.verticalOffset);
}

void HeifDecoderImpl::getErrMsg(std::string& errMsg)
{
    errMsg = errMsg_;
}

void HeifDecoderImpl::SetHardwareDecodeErrMsg(const uint32_t width, const uint32_t height)
{
    std::stringstream sstream;
    sstream << "HEIF Hardware Decode Failed, Width: ";
    sstream << width;
    sstream << ", Height: ";
    sstream << height;
    errMsg_ = sstream.str();
}

uint32_t HeifDecoderImpl::getColorDepth()
{
    // no need to implement
    return 0;
}

bool HeifDecoderImpl::SwDecodeHeifsOnceFrame(uint32_t index, const HevcSoftDecodeParam &refParam, bool isStatic)
{
    HevcSoftDecodeParam tmpParam = refParam;
    CHECK_ERROR_RETURN_RET_LOG(!AllocateBufferSize(tmpParam, isStatic), false, "AllocateBuffer failed.");
    if (!SwDecodeHeifsFrameImage(index, tmpParam, isStatic)) {
        DeleteParamBuffer(tmpParam);
        IMAGE_LOGE("SwDecodeHeifsFrameImage decode first frame failed.");
        return false;
    }
    if (isStatic) {
        DeleteParamBuffer(tmpParam);
        return true;
    }
    params_[index] = tmpParam;
    return true;
}

bool HeifDecoderImpl::SwDecodeHeifsImage(uint32_t index, HevcSoftDecodeParam &param)
{
    CHECK_ERROR_RETURN_RET(!parser_, false);
    param.gridInfo.decodeMode = DecodeMode::VIDEO;
    // param.bufferSize is 0 here (SwDecode() does not fill it), so compare the cached frame against
    // the real destination capacity instead; a cached frame that does not fit must be re-decoded.
    if (!HasDecodedFrame(index) || params_[index].bufferSize > dstBufferSize_) {
        DeleteParamsBuffer();
        if (!isFirstFrameDecoded_) {
            SwDecodeHeifsStaticImage(param);
            CHECK_ERROR_RETURN_RET(!SwDecodeHeifsOnceFrame(0, param), false);
            isFirstFrameDecoded_ = true;
        }
        HeifsFrameGroup frameGroup;
        auto getInfoRet = parser_->GetHeifsGroupFrameInfo(index, frameGroup);
        CHECK_ERROR_RETURN_RET_LOG(getInfoRet != heif_error_ok, false, "GetHeifsGroupFrameInfo failed.");
        for (uint32_t i = frameGroup.beginFrameIndex; i < frameGroup.endFrameIndex; i++) {
            if (i == 0 && params_.count(0) != 0) {
                continue;
            }
            CHECK_ERROR_RETURN_RET(!SwDecodeHeifsOnceFrame(i, param), false);
        }
    }
    return GetSwDecodeHeifsDecodedParam(index, param);
}

bool HeifDecoderImpl::SwDecodeHeifsFrameImage(uint32_t index, HevcSoftDecodeParam &param, bool isStatic)
{
    CHECK_ERROR_RETURN_RET(!parser_, false);
    ExtDecodeFuncs extFuncs;
    bool loadHeifsDecoderFailed = !GetExtDecodeFuncs(extManager_, extFuncs) || !extFuncs.heifsDecode;
    CHECK_ERROR_RETURN_RET(loadHeifsDecoderFailed, false);
    CHECK_ERROR_RETURN_RET(!CreateHeifsSwDecoder(param, extFuncs.heifsCreateDecoder), false);
    uint32_t sampleCount = 0;
    CHECK_ERROR_RETURN_RET(!GetHeifsFrameCount(sampleCount), false);
    IMAGE_LOGD("Heifs frame count: %{public}d", sampleCount);
    CHECK_ERROR_RETURN_RET(index >= sampleCount, false);
    std::vector<uint8_t> inputs;
    auto ret = parser_->GetHeifsMovieFrameData(index, inputs, isStatic);
    CHECK_ERROR_RETURN_RET_LOG(ret != heif_error_ok, false,
        "GetHeifsMovieFrameData failed: %{public}d", ret);
    CHECK_ERROR_RETURN_RET(!ProcessChunkHead(inputs.data(), inputs.size()), false);
    int32_t retCode = extFuncs.heifsDecode(swDecHeifsHandle_, inputs, param);
    CHECK_ERROR_RETURN_RET_LOG(retCode != 0, false,
        "HeifsSoftwareDecode decode failed: %{public}d", retCode);
    return true;
}

bool HeifDecoderImpl::GetHeifsFrameCount(uint32_t &sampleCount)
{
    if (IsHeifsImage()) {
        CHECK_ERROR_RETURN_RET(!parser_, false);
        CHECK_ERROR_RETURN_RET(parser_->GetHeifsFrameCount(sampleCount) != heif_error_ok, false);
        return true;
    }
    IMAGE_LOGD("GetHeifsFrameCount is not heifs image");
    return false;
}

bool HeifDecoderImpl::IsHeifsImage()
{
    if (!animationImage_ || !animationImage_->IsMovieImage()) {
        IMAGE_LOGD("IsHeifsImage() is not movie image.");
        return false;
    }
    bool isHeifs = false;
    CHECK_ERROR_RETURN_RET(!parser_, false);
    auto ret = parser_->IsHeifsImage(isHeifs);
    if (ret != heif_error_ok) {
        return false;
    }
    return isHeifs;
}

uint32_t HeifDecoderImpl::GetHeifsDelayTime(uint32_t index, int32_t &value)
{
    CHECK_ERROR_RETURN_RET(!IsHeifsImage(), ERR_MEDIA_FORMAT_UNSUPPORT);
    CHECK_ERROR_RETURN_RET(!parser_, ERROR);
    auto ret = parser_->GetHeifsDelayTime(index, value);
    CHECK_ERROR_RETURN_RET_LOG(ret != heif_error_ok, ERROR,
        "GetHeifsDelayTime failed, ret : %{public}d", ret);
    return SUCCESS;
}

uint32_t HeifDecoderImpl::GetHeifsCanvasPixelSize(uint32_t index, int32_t &value, bool isWidth)
{
    CHECK_ERROR_RETURN_RET(!IsHeifsImage(), ERR_MEDIA_FORMAT_UNSUPPORT);

    value = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t ret = parser_->GetHeifsCanvasPixelWidthHeight(index, width, height);
    CHECK_ERROR_RETURN_RET_LOG(ret != heif_error_ok, ERR_IMAGE_INVALID_PARAM, "Get HeifsCanvasPixelHeight failed.");

    constexpr uint32_t kInt32Max =
        static_cast<uint32_t>(std::numeric_limits<int32_t>::max());
    if (isWidth) {
        if (width > kInt32Max) {
            return ERR_MEDIA_VALUE_INVALID;
        }
        value = static_cast<int32_t>(width);
    } else {
        if (height > kInt32Max) {
            return ERR_MEDIA_VALUE_INVALID;
        }
        value = static_cast<int32_t>(height);
    }
    return SUCCESS;
}

bool HeifDecoderImpl::CreateHeifsSwDecoder(HevcSoftDecodeParam &refParam,
    HeifsSoftwareCreateDecoderFunc createDecoderFunc)
{
    if (swDecHeifsHandle_) {
        return true;
    }
    CHECK_ERROR_RETURN_RET_LOG(!createDecoderFunc, false,
        "CreateHeifsSwDecoder LoadImageFwkExtNativeSo failed.");
    auto ret = createDecoderFunc(swDecHeifsHandle_, refParam);
    CHECK_ERROR_RETURN_RET_LOG(ret != 0, false, "CreateHeifsSwDecoder create decoder failed: %{public}d", ret);
    return true;
}

void HeifDecoderImpl::DeleteHeifsSwDecoder()
{
    if (!swDecHeifsHandle_) {
        return;
    }
    ExtDecodeFuncs extFuncs;
    bool loadHeifsDeleteDecoderFailed = !GetExtDecodeFuncs(extManager_, extFuncs) || !extFuncs.heifsDeleteDecoder;
    CHECK_ERROR_RETURN_LOG(loadHeifsDeleteDecoderFailed, "DeleteHeifsSwDecoder LoadImageFwkExtNativeSo failed.");
    auto ret = extFuncs.heifsDeleteDecoder(swDecHeifsHandle_);
    // The delete function has been called, so the handle must never be reused whatever it returned.
    swDecHeifsHandle_ = nullptr;
    CHECK_ERROR_RETURN_LOG(ret != 0, "DeleteHeifsSwDecoder delete decoder failed: %{public}d", ret);
}

bool HeifDecoderImpl::HasDecodedFrame(uint32_t index)
{
    return params_.count(index) != 0;
}

void HeifDecoderImpl::GetStaticAllocSize(uint32_t &width, uint32_t &height)
{
    width = 0;
    height = 0;
    CHECK_ERROR_RETURN_LOG(!primaryImage_, "%{public}s primary image is null", __func__);
    width = primaryImage_->GetOriginalWidth();
    height = primaryImage_->GetOriginalHeight();
    // The static frame is decoded from the primary item while the canvas is declared by the sample
    // entry. When the two declarations disagree the software decoder may write the frame of the
    // larger one, so allocate for the larger size instead of trusting the primary item only.
    width = std::max(width, animationImageInfo_.mWidth);
    height = std::max(height, animationImageInfo_.mHeight);
}

bool HeifDecoderImpl::CheckTotalBufferSize(bool isStatic)
{
    bool paramsSizeOverflow = !params_.empty() &&
        ImageUtils::CheckMulOverflow<uint64_t>(dstBufferSize_, params_.size());
    CHECK_ERROR_RETURN_RET_LOG(paramsSizeOverflow, false,
        "%{public}s mul overflow", __func__);
    uint64_t curBufferSize = dstBufferSize_ * params_.size();
    uint64_t addBufferSize = isStatic ? dstPrimaryImageBufferSize_ : dstBufferSize_;
    CHECK_ERROR_RETURN_RET_LOG(ImageUtils::HasOverflowed64(curBufferSize, addBufferSize), false,
        "%{public}s add overflow", __func__);
    curBufferSize += addBufferSize;
    CHECK_ERROR_RETURN_RET_LOG(SkImageInfo::ByteSizeOverflowed(curBufferSize), false,
        "%{public}s too large byteCount: %{public}llu", __func__, static_cast<unsigned long long>(curBufferSize));
    CHECK_ERROR_RETURN_RET_LOG(!isStatic && curBufferSize > MALLOC_MAX_LENTH, false,
        "%{public}s heifs total buffer size too large: %{public}llu", __func__,
        static_cast<unsigned long long>(curBufferSize));
    CHECK_ERROR_RETURN_RET_LOG(isStatic && curBufferSize > static_cast<uint64_t>(INT32_MAX), false,
        "%{public}s heif static image buffer size too large: %{public}llu", __func__,
        static_cast<unsigned long long>(curBufferSize));
    return true;
}

bool HeifDecoderImpl::GetCheckedStaticAllocSize(uint32_t &width, uint32_t &height)
{
    GetStaticAllocSize(width, height);
    // The dimensions are derived from the file, so validate them before they are narrowed to the
    // width/height of BufferRequestConfig and before DMA memory is requested: never request a
    // zero sized buffer and never exceed the limit the static path already enforces on bytes.
    bool invalidAllocSize = width == 0 || height == 0 ||
        width > static_cast<uint32_t>(INT32_MAX) || height > static_cast<uint32_t>(INT32_MAX);
    CHECK_ERROR_RETURN_RET_LOG(invalidAllocSize, false, "%{public}s invalid static alloc size", __func__);
    // RGBA8888 is the largest pixel format requested here, so 4 bytes per pixel is an upper
    // bound and the product cannot overflow uint64_t once both dimensions fit int32_t.
    uint64_t allocByteCount = static_cast<uint64_t>(width) * height * 4;
    CHECK_ERROR_RETURN_RET_LOG(allocByteCount > static_cast<uint64_t>(INT32_MAX), false,
        "%{public}s heif static alloc size too large: %{public}llu", __func__,
        static_cast<unsigned long long>(allocByteCount));
    return true;
}

#if !defined(CROSS_PLATFORM)
bool HeifDecoderImpl::AllocSurfaceBuffer(HevcSoftDecodeParam &param, uint32_t allocWidth, uint32_t allocHeight)
{
    BufferRequestConfig requestConfig = {
        .width = allocWidth,
        .height = allocHeight,
        .strideAlignment = 0x8, // set 0x8 as default value to alloc SurfaceBufferImpl
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888, // hardware decode only support rgba8888
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA | BUFFER_USAGE_MEM_MMZ_CACHE,
        .timeout = 0,
    };
    auto formatSearch = PIXELFORMAT_TOGRAPHIC_MAP.find(param.dstPixFmt);
    requestConfig.format = (formatSearch != PIXELFORMAT_TOGRAPHIC_MAP.end()) ?
        formatSearch->second : GRAPHIC_PIXEL_FMT_RGBA_8888;
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    CHECK_ERROR_RETURN_RET(sb->Alloc(requestConfig) != GSERROR_OK, false);
    void* virAddr = sb->GetVirAddr();
    CHECK_ERROR_RETURN_RET_LOG(virAddr == nullptr, false, "%{public}s get vir addr failed", __func__);
    void* nativeBuffer = sb.GetRefPtr();
    CHECK_ERROR_RETURN_RET(ImageUtils::SurfaceBuffer_Reference(nativeBuffer) != GSERROR_OK, false);
    param.isSharedMemory = false;
    param.dstBuffer = static_cast<uint8_t*>(virAddr);
    param.bufferSize = sb->GetSize();
    param.hwBuffer = nativeBuffer;
    param.dstStride = static_cast<uint64_t>(sb->GetStride());
    return true;
}
#endif

bool HeifDecoderImpl::AllocateBufferSize(HevcSoftDecodeParam &param, bool isStatic)
{
    bool missingStaticPrimaryImage = isStatic && !primaryImage_;
    CHECK_ERROR_RETURN_RET(missingStaticPrimaryImage, false);
    bool totalBufferSizeValid = CheckTotalBufferSize(isStatic);
    CHECK_ERROR_RETURN_RET(!totalBufferSizeValid, false);
#if defined(CROSS_PLATFORM)
    IMAGE_LOGE("Unsupport dma mem alloc");
    return false;
#else
    uint32_t allocWidth = dstWidth_;
    uint32_t allocHeight = dstHeight_;
    if (isStatic) {
        bool allocSizeValid = GetCheckedStaticAllocSize(allocWidth, allocHeight);
        CHECK_ERROR_RETURN_RET(!allocSizeValid, false);
    }
    return AllocSurfaceBuffer(param, allocWidth, allocHeight);
#endif
}

void HeifDecoderImpl::DeleteParamBuffer(HevcSoftDecodeParam &param)
{
#if !defined(CROSS_PLATFORM)
    if (param.dstBuffer != nullptr) {
        ImageUtils::SurfaceBuffer_Unreference(static_cast<SurfaceBuffer *>(param.hwBuffer));
        param.hwBuffer = nullptr;
    }
#else
    IMAGE_LOGE("DeleteParamBuffer unsupport.");
#endif
}

void HeifDecoderImpl::DeleteParamsBuffer()
{
    for (auto& [_, v] : params_) {
        DeleteParamBuffer(v);
    }
    decltype(params_){}.swap(params_);
}

bool HeifDecoderImpl::GetSwDecodeHeifsDecodedParam(uint32_t index, HevcSoftDecodeParam &param)
{
    IMAGE_LOGD("GetSwDecodeHeifsDecodedParam in. index:%{public}d", index);
    CHECK_ERROR_RETURN_RET(params_.count(index) == 0, false);
    return CopyParamBuffer(param, params_[index]);
}

bool HeifDecoderImpl::CopyParamBuffer(HevcSoftDecodeParam &dst, const HevcSoftDecodeParam &src)
{
    CHECK_ERROR_RETURN_RET(dst.dstBuffer == nullptr || src.dstBuffer == nullptr || src.bufferSize == 0, false);
    // The destination is the buffer handed over by setDstBuffer(); its capacity is the size passed
    // by SetDstBufferSize(), never the size of the source frame.
    const uint64_t dstCapacity = dstBufferSize_;
    CHECK_ERROR_RETURN_RET_LOG(dstCapacity == 0 || src.bufferSize > dstCapacity, false,
        "%{public}s frame buffer %{public}u exceeds dst buffer %{public}llu", __func__,
        src.bufferSize, static_cast<unsigned long long>(dstCapacity));
    return memcpy_s(dst.dstBuffer, static_cast<size_t>(dstCapacity), src.dstBuffer, src.bufferSize) == EOK;
}

void HeifDecoderImpl::SetDstBufferSize(uint64_t byteCount)
{
    dstBufferSize_ = byteCount;
}

void HeifDecoderImpl::SetDstPrimaryImageBufferSize(uint64_t byteCount)
{
    dstPrimaryImageBufferSize_ = byteCount;
}

void HeifDecoderImpl::SetDstImageInfo(uint32_t dstWidth, uint32_t dstHeight)
{
    dstWidth_ = dstWidth;
    dstHeight_ = dstHeight;
}

void HeifDecoderImpl::SwDecodeHeifsStaticImage(HevcSoftDecodeParam &param)
{
    CHECK_ERROR_RETURN(!parser_);
    if (parser_->IsNeedDecodeHeifsStaticImage()) {
        bool ret = SwDecodeHeifsOnceFrame(0, param, true);
        IMAGE_LOGI("Need Decode Heifs Static Image, ret:%{public}d", static_cast<int>(ret));
    }
}

void HeifDecoderImpl::GetAnimationSize(Size &animationSize)
{
    CHECK_ERROR_RETURN(!animationImage_);
    animationSize.width = animationImageInfo_.mWidth;
    animationSize.height = animationImageInfo_.mHeight;
}

bool HeifDecoderImpl::IsWithoutPrimaryImageHeifs()
{
    return primaryImage_ && primaryImage_->IsMovieImage();
}
} // namespace ImagePlugin
} // namespace OHOS
#endif

HeifDecoder* CreateHeifDecoderImpl(void)
{
#ifdef HEIF_HW_DECODE_ENABLE
    return new OHOS::ImagePlugin::HeifDecoderImpl();
#else
    return nullptr;
#endif
}
