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

#include "heif_parser.h"
#include "box/item_property_aux_box.h"
#include "box/item_property_basic_box.h"
#include "box/item_property_display_box.h"
#include "box/item_property_transform_box.h"
#include "securec.h"
#include "image_log.h"

#include <algorithm>
#include <limits>
#include <cstring>
#include <set>

namespace OHOS {
namespace ImagePlugin {

const auto EXIF_ID = "Exif\0\0";
const auto HEIF_AUXTTYPE_ID_FRAGMENT_MAP = "urn:com:huawei:photo:5:0:0:aux:fragmentmap";
const std::set<std::string> INFE_ITEM_TYPE = {
    "hvc1", "grid", "tmap", "iden", "mime", "av01"
};
const static uint32_t HEIF_MAX_EXIF_SIZE = 128 * 1024;
const static uint32_t HEIF_MAX_SAMPLE_SIZE = 20 * 1024 * 1024;
const static uint32_t FRAME_INDEX_DELTA = 1;
const static uint32_t MS_PER_SECOND = 1000;
const static uint32_t MAX_TOP_LEVEL_BOXES = 1000;
// Keep primary size traversal within the decoder's identity-image recursion limit.
const static uint32_t MAX_PRIMARY_IDEN_DEPTH = 300;
// Metadata stays alive for the whole decoder lifetime, and several items may point at the same file
// region, so both a single item and the accumulated size must be bounded.
const static size_t MAX_METADATA_ITEM_SIZE = 16 * 1024 * 1024;
const static size_t MAX_TOTAL_METADATA_SIZE = 64 * 1024 * 1024;
// Upper bound of the image reference graph walked by the cycle check.
const static size_t MAX_IMAGE_GRAPH_NODES = 4096;

static bool HasOverflowed(uint32_t num1, uint32_t num2)
{
    return num1 > std::numeric_limits<uint32_t>::max() - num2;
}

static bool HasOverflowedSizeT(size_t num1, size_t num2)
{
    return num1 > std::numeric_limits<size_t>::max() - num2;
}

// Thumbnails, auxiliary images and the gainmap are all strong references held by HeifImage. Adding
// one more edge is only safe when the target cannot already reach the source, otherwise the images
// in the cycle keep each other alive and are never released.
static bool IsImageReachable(const std::shared_ptr<HeifImage> &from, const std::shared_ptr<HeifImage> &target)
{
    CHECK_ERROR_RETURN_RET(from == nullptr || target == nullptr, false);
    if (from == target) {
        return true;
    }
    std::vector<std::shared_ptr<HeifImage>> pending{from};
    std::set<const HeifImage *> visited;
    visited.insert(from.get());
    while (!pending.empty()) {
        // The graph is unexpectedly large, refuse to extend it rather than risk a cycle.
        CHECK_ERROR_RETURN_RET(visited.size() > MAX_IMAGE_GRAPH_NODES, true);
        auto current = pending.back();
        pending.pop_back();
        std::vector<std::shared_ptr<HeifImage>> next = current->GetThumbnailImages();
        for (const auto &aux : current->GetAuxImages()) {
            next.push_back(aux);
        }
        next.push_back(current->GetGainmapImage());
        for (const auto &node : next) {
            if (node == nullptr) {
                continue;
            }
            if (node == target) {
                return true;
            }
            if (visited.insert(node.get()).second) {
                pending.push_back(node);
            }
        }
    }
    return false;
}

static bool CalcSpsImageSize(const HvccSpsConfig &spsConfig, uint32_t &width, uint32_t &height)
{
    uint64_t subWidthC = (spsConfig.chromaFormatIdc == 1 || spsConfig.chromaFormatIdc == 2) ? 2 : 1;
    uint64_t subHeightC = (spsConfig.chromaFormatIdc == 1) ? 2 : 1;
    uint64_t cropWidth = (static_cast<uint64_t>(spsConfig.confWinLefOffset) +
        spsConfig.confWinRightOffset) * subWidthC;
    uint64_t cropHeight = (static_cast<uint64_t>(spsConfig.confWinTopOffset) +
        spsConfig.confWinBottomOffset) * subHeightC;
    bool invalidSize = spsConfig.picWidthInLumaSamples <= cropWidth ||
        spsConfig.picHeightInLumaSamples <= cropHeight;
    CHECK_ERROR_RETURN_RET_LOG(invalidSize, false, "invalid heifs sps image size");
    width = static_cast<uint32_t>(spsConfig.picWidthInLumaSamples - cropWidth);
    height = static_cast<uint32_t>(spsConfig.picHeightInLumaSamples - cropHeight);
    return true;
}

// The software decoder receives every NAL of the hvcC box and may activate any of the SPS NALs it
// carries, so the destination buffer must cover the largest one instead of the first one only.
static bool CalcMaxSpsImageSize(const std::shared_ptr<HeifHvccBox> &hvcc, uint32_t &width, uint32_t &height)
{
    width = 0;
    height = 0;
    CHECK_ERROR_RETURN_RET(!hvcc, false);
    std::vector<HvccSpsConfig> spsConfigs;
    CHECK_ERROR_RETURN_RET(!hvcc->ParseAllSpsConfigs(spsConfigs), false);
    bool found = false;
    for (const auto &spsConfig : spsConfigs) {
        uint32_t spsWidth = 0;
        uint32_t spsHeight = 0;
        if (!CalcSpsImageSize(spsConfig, spsWidth, spsHeight)) {
            continue;
        }
        width = found ? std::max(width, spsWidth) : spsWidth;
        height = found ? std::max(height, spsHeight) : spsHeight;
        found = true;
    }
    return found;
}

static void UpdateImageSizeFromSps(const std::shared_ptr<HeifImage> &image, uint32_t spsWidth, uint32_t spsHeight)
{
    uint32_t width = image->GetOriginalWidth();
    uint32_t height = image->GetOriginalHeight();
    bool needSpsSize = spsWidth > width || spsHeight > height;
    CHECK_ERROR_RETURN(!needSpsSize);
    IMAGE_LOGW("ispe size (%{public}u x %{public}u) < sps size (%{public}u x %{public}u), using sps size",
        width, height, spsWidth, spsHeight);
    // Only enlarge: a smaller SPS dimension must never shrink the size declared by ispe, otherwise
    // the buffer allocated from it gets smaller than the frame the decoder may write.
    image->SetOriginalSize(std::max(width, spsWidth), std::max(height, spsHeight));
}

HeifParser::HeifParser() = default;

HeifParser::~HeifParser() = default;

heif_error HeifParser::MakeFromMemory(const void *data, size_t size, bool isNeedCopy, std::shared_ptr<HeifParser> *out)
{
    CHECK_ERROR_RETURN_RET(!data, heif_error_no_data);
    auto input_stream = std::make_shared<HeifBufferInputStream>((const uint8_t *) data, size, isNeedCopy);
    return MakeFromStream(input_stream, out);
}

heif_error HeifParser::MakeFromStream(const std::shared_ptr<HeifInputStream> &stream, std::shared_ptr<HeifParser> *out)
{
    CHECK_ERROR_RETURN_RET(!stream, heif_error_no_data);
    std::shared_ptr<HeifParser> file = std::make_shared<HeifParser>(stream);

    auto maxSize = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    HeifStreamReader reader(stream, 0, maxSize);

    heif_error errorBox = file->AssembleBoxes(reader);
    if (errorBox != heif_error_ok) {
        return errorBox;
    }

    heif_error errorImage = file->AssembleImages();
    heif_error errorAnimationImage = file->AssembleAnimationImages();
    if (errorImage != heif_error_ok && errorAnimationImage != heif_error_ok) {
        return errorAnimationImage != heif_error_not_heifs ? errorAnimationImage : errorImage;
    }

    CHECK_ERROR_RETURN_RET(!out, heif_error_no_data);
    *out = std::move(file);
    return errorBox;
}

heif_error HeifParser::Write(HeifStreamWriter &writer)
{
    heif_error err = CheckExtentData();
    CHECK_ERROR_RETURN_RET(err != heif_error_ok, err);
    for (auto &box: topBoxes_) {
        box->InferAllFullBoxVersion();
        err = box->Write(writer);
        CHECK_ERROR_RETURN_RET(err != heif_error_ok, err);
    }

    if (ilocBox_) {
        return ilocBox_->WriteMdatBox(writer);
    }
    return heif_error_ok;
}

heif_item_id HeifParser::GetPrimaryItemId() const
{
    CHECK_ERROR_RETURN_RET(!pitmBox_, 0);
    return pitmBox_->GetItemId();
}

void HeifParser::GetAllItemId(std::vector<heif_item_id> &itemIdList) const
{
    for (const auto &infeBox: infeBoxes_) {
        if (infeBox.second != nullptr) {
            itemIdList.push_back(infeBox.second->GetItemId());
        }
    }
}

heif_error HeifParser::AssembleBoxes(HeifStreamReader &reader)
{
    while (true) {
        std::shared_ptr<HeifBox> box;
        uint32_t recursionCount = 0;
        heif_error error = HeifBox::MakeFromReader(reader, &box, recursionCount);
        if (reader.IsAtEnd() || error == heif_error_eof) {
            break;
        }
        if (error != heif_error_ok) {
            return error;
        }
        CHECK_ERROR_RETURN_RET(!box, heif_error_no_meta);
        
        CHECK_ERROR_RETURN_RET(topBoxes_.size() >= MAX_TOP_LEVEL_BOXES, heif_error_too_many_boxes);
        topBoxes_.push_back(box);
        if (box->GetBoxType() == BOX_TYPE_META) {
            metaBox_ = std::dynamic_pointer_cast<HeifMetaBox>(box);
        }
        if (box->GetBoxType() == BOX_TYPE_MOOV) {
            moovBox_ = std::dynamic_pointer_cast<HeifMoovBox>(box);
        }
        if (box->GetBoxType() == BOX_TYPE_FTYP) {
            ftypBox_ = std::dynamic_pointer_cast<HeifFtypBox>(box);
        }
    }

    CHECK_ERROR_RETURN_RET(!ftypBox_, heif_error_no_ftyp);

    if (moovBox_ && isSequenceMajorBrand()) {
        return AssembleMovieBoxes();
    }

    CHECK_ERROR_RETURN_RET(!metaBox_, heif_error_no_meta);

    hdlrBox_ = metaBox_->GetChild<HeifHdlrBox>(BOX_TYPE_HDLR);
    CHECK_ERROR_RETURN_RET(!hdlrBox_ || hdlrBox_->GetHandlerType() != HANDLER_TYPE_PICT, heif_error_invalid_handler);

    pitmBox_ = metaBox_->GetChild<HeifPtimBox>(BOX_TYPE_PITM);
    CHECK_ERROR_RETURN_RET(!pitmBox_, heif_error_no_pitm);

    iinfBox_ = metaBox_->GetChild<HeifIinfBox>(BOX_TYPE_IINF);
    CHECK_ERROR_RETURN_RET(!iinfBox_, heif_error_no_iinf);
    std::vector<std::shared_ptr<HeifInfeBox>> infes = iinfBox_->GetChildren<HeifInfeBox>(BOX_TYPE_INFE);
    for (auto &infe: infes) {
        infeBoxes_.insert(std::make_pair(infe->GetItemId(), infe));
    }

    irefBox_ = metaBox_->GetChild<HeifIrefBox>(BOX_TYPE_IREF);

    iprpBox_ = metaBox_->GetChild<HeifIprpBox>(BOX_TYPE_IPRP);
    CHECK_ERROR_RETURN_RET(!iprpBox_, heif_error_no_iprp);

    ipcoBox_ = iprpBox_->GetChild<HeifIpcoBox>(BOX_TYPE_IPCO);
    CHECK_ERROR_RETURN_RET(!ipcoBox_, heif_error_no_ipco);

    std::vector<std::shared_ptr<HeifIpmaBox>> ipmas = iprpBox_->GetChildren<HeifIpmaBox>(BOX_TYPE_IPMA);
    if (ipmas.empty()) {
        return heif_error_no_ipma;
    }
    ipmaBox_ = std::make_shared<HeifIpmaBox>();
    for (auto &ipma : ipmas) {
        ipmaBox_->MergeImpaBoxes(*ipma);
    }
    idatBox_ = metaBox_->GetChild<HeifIdatBox>(BOX_TYPE_IDAT);

    ilocBox_ = metaBox_->GetChild<HeifIlocBox>(BOX_TYPE_ILOC);
    CHECK_ERROR_RETURN_RET(!ilocBox_, heif_error_no_iloc);
    return heif_error_ok;
}

bool HeifParser::HasItemId(heif_item_id itemId) const
{
    return infeBoxes_.find(itemId) != infeBoxes_.end();
}

std::string HeifParser::GetItemType(heif_item_id itemId) const
{
    auto infe_box = GetInfeBox(itemId);
    CHECK_ERROR_RETURN_RET(!infe_box, "");
    return infe_box->GetItemType();
}

std::string HeifParser::GetItemContentType(heif_item_id itemId) const
{
    auto infe_box = GetInfeBox(itemId);
    CHECK_ERROR_RETURN_RET(!infe_box, "");
    return infe_box->GetContentType();
}

std::string HeifParser::GetItemUriType(heif_item_id itemId) const
{
    auto infe_box = GetInfeBox(itemId);
    CHECK_ERROR_RETURN_RET(!infe_box, "");
    return infe_box->GetItemUriType();
}


heif_error HeifParser::GetAllProperties(heif_item_id itemId, std::vector<std::shared_ptr<HeifBox>> &properties) const
{
    CHECK_ERROR_RETURN_RET(!ipcoBox_, heif_error_no_ipco);
    CHECK_ERROR_RETURN_RET(!ipmaBox_, heif_error_no_ipma);
    return ipcoBox_->GetProperties(itemId, ipmaBox_, properties);
}

heif_error HeifParser::GetGridLength(heif_item_id itemId, size_t &length)
{
    if (!HasItemId(itemId)) {
        return heif_error_item_not_found;
    }
    CHECK_ERROR_RETURN_RET(!ilocBox_, heif_error_no_iloc);
    auto items = ilocBox_->GetItems();
    const HeifIlocBox::Item *ilocItem = nullptr;
    auto iter = std::find_if(items.begin(), items.end(), [&itemId](const auto &item) {
        return item.itemId == itemId;
    });
    if (iter != items.end()) {
        ilocItem = &*iter;
    } else {
        return heif_error_item_data_not_found;
    }
    return ilocBox_->GetIlocDataLength(*ilocItem, length);
}

heif_error HeifParser::GetItemData(heif_item_id itemId, std::vector<uint8_t> *out, heif_header_option option) const
{
    if (!HasItemId(itemId)) {
        return heif_error_item_not_found;
    }

    auto infe_box = GetInfeBox(itemId);
    CHECK_ERROR_RETURN_RET(!infe_box, heif_error_item_not_found);

    CHECK_ERROR_RETURN_RET(!ilocBox_, heif_error_no_iloc);

    std::string item_type = infe_box->GetItemType();
    const auto& items = ilocBox_->GetItems();
    const HeifIlocBox::Item *ilocItem = nullptr;
    for (const auto &item: items) {
        if (item.itemId == itemId) {
            ilocItem = &item;
            break;
        }
    }
    if (!ilocItem) {
        return heif_error_item_data_not_found;
    }

    if (item_type == "hvc1") {
        auto hvcc = GetProperty<HeifHvccBox>(itemId);
        CHECK_ERROR_RETURN_RET(!hvcc, heif_error_no_hvcc);
        bool cond = (option != heif_no_header && !hvcc->GetHeaders(out));
        CHECK_ERROR_RETURN_RET(cond, heif_error_item_data_not_found);

        if (option != heif_only_header) {
            return ilocBox_->ReadData(*ilocItem, inputStream_, idatBox_, out);
        }
    } else if (item_type == "av01") {
        auto av1c = GetProperty<HeifAv1CBox>(itemId);
        CHECK_ERROR_RETURN_RET(!av1c, heif_error_no_av1c);
        CHECK_ERROR_RETURN_RET(!IsSupportedAvifPixel(av1c->GetAVIFPixelFormat(), av1c->GetBitDepth()),
                               heif_error_not_support_avif);
        return GetAVIFItemData(ilocItem, av1c, out);
    } else {
        return ilocBox_->ReadData(*ilocItem, inputStream_, idatBox_, out);
    }

    return heif_error_ok;
}

void HeifParser::GetTileImages(heif_item_id gridItemId, std::vector<std::shared_ptr<HeifImage>> &out)
{
    auto infe = GetInfeBox(gridItemId);
    CHECK_ERROR_RETURN(!infe || infe->GetItemType() != "grid");
    CHECK_ERROR_RETURN(!irefBox_);
    auto toItemIds = irefBox_->GetReferences(gridItemId, BOX_TYPE_DIMG);
    for (heif_item_id toItemId: toItemIds) {
        auto tileImage = GetImage(toItemId);
        if (tileImage) {
            out.push_back(tileImage);
        }
    }
}

void HeifParser::GetIdenImage(heif_item_id itemId, std::shared_ptr<HeifImage> &out)
{
    auto infe = GetInfeBox(itemId);
    CHECK_ERROR_RETURN(!infe || infe->GetItemType() != "iden");
    CHECK_ERROR_RETURN(!irefBox_);
    auto toItemIds = irefBox_->GetReferences(itemId, BOX_TYPE_DIMG);
    for (heif_item_id toItemId: toItemIds) {
        auto idenImage = GetImage(toItemId);
        if (idenImage) {
            out = idenImage;
            return;
        }
    }
}

std::shared_ptr<HeifInfeBox> HeifParser::GetInfeBox(heif_item_id itemId) const
{
    auto iter = infeBoxes_.find(itemId);
    if (iter == infeBoxes_.end()) {
        return nullptr;
    }
    return iter->second;
}

heif_error HeifParser::AssembleImages()
{
    images_.clear();
    primaryImage_.reset();
    std::vector<heif_item_id> allItemIds;
    GetAllItemId(allItemIds);
    ExtractProperties(allItemIds);
    CHECK_ERROR_RETURN_RET(!primaryImage_, heif_error_primary_item_not_found);
    ExtractPrimaryIdenImageSize();
    ExtractGainmap(allItemIds);
    ExtractDerivedImageProperties();
    ExtractNonMasterImages();
    ExtractMetadata(allItemIds);
    ExtractBlobMetadata(allItemIds);
    return heif_error_ok;
}

heif_error HeifParser::AssembleAnimationImages()
{
    animationImage_.reset();
    bool isHeifs = moovBox_ && isSequenceMajorBrand();
    if (isHeifs) {
        std::shared_ptr<HeifImage> image = std::make_shared<HeifImage>(0);
        image->SetMovieImage(true);
        ExtractMovieImageProperties(image);
        if (!primaryImage_) {
            image->SetPrimaryImage(true);
            primaryImage_ = image;
        }
        animationImage_ = image;
        return heif_error_ok;
    }
    return heif_error_not_heifs;
}

void HeifParser::ExtractProperties(const std::vector<heif_item_id> &allItemIds)
{
    for (heif_item_id itemId: allItemIds) {
        // extract Image Item
        auto infe = GetInfeBox(itemId);
        if (!infe) {
            continue;
        }
        const std::string& itemType = infe->GetItemType();
        if (INFE_ITEM_TYPE.find(itemType) == INFE_ITEM_TYPE.end()) {
            continue;
        }
        auto image = std::make_shared<HeifImage>(itemId);
        if (itemType == "tmap") {
            tmapImage_ = image;
            ExtractImageProperties(tmapImage_);
            continue;
        }
        images_.insert(std::make_pair(itemId, image));
        if (pitmBox_ && !infe->IsHidden() && itemId == pitmBox_->GetItemId()) {
            image->SetPrimaryImage(true);
            primaryImage_ = image;
        }
        ExtractImageProperties(image);
    }
}

void HeifParser::ExtractIT35Metadata(const heif_item_id& metadataItemId)
{
    if (GetItemType(metadataItemId) != "it35") {
        return;
    }
    std::vector<uint8_t> extendInfo;
    heif_error err = GetItemData(metadataItemId, &(extendInfo));
    if (err != heif_error_ok || extendInfo.empty()) {
        return;
    }
    CHECK_ERROR_RETURN(!primaryImage_);
    primaryImage_->SetUWAInfo(extendInfo);
}

void HeifParser::ExtractISOMetadata(const heif_item_id& itemId)
{
    if (GetItemType(itemId) != "tmap") {
        return;
    }
    std::vector<uint8_t> extendInfo;
    heif_error err = GetItemData(itemId, &extendInfo);
    if (err != heif_error_ok || extendInfo.empty()) {
        return ;
    }
    CHECK_ERROR_RETURN(!primaryImage_);
    primaryImage_->SetISOMetadata(extendInfo);
}

void HeifParser::ExtractFragmentMetadata(const heif_item_id& itemId)
{
    HeifFragmentMetadata extendInfo;
    auto ispe = GetProperty<HeifIspeBox>(itemId);
    if (ispe) {
        extendInfo.width = ispe->GetWidth();
        extendInfo.height = ispe->GetHeight();
    }
    auto rloc = GetProperty<HeifRlocBox>(itemId);
    if (rloc) {
        extendInfo.horizontalOffset = rloc->GetX();
        extendInfo.verticalOffset = rloc->GetY();
    }
    CHECK_ERROR_RETURN(!primaryImage_);
    primaryImage_->SetFragmentMetadata(extendInfo);
}

void HeifParser::ExtractDisplayData(std::shared_ptr<HeifImage>& image, heif_item_id& itemId)
{
    auto mdcv = GetProperty<HeifMdcvBox>(itemId);
    auto clli = GetProperty<HeifClliBox>(itemId);
    if (mdcv == nullptr && clli == nullptr) {
        return;
    }
    DisplayColourVolume displayColourVolume{};
    ContentLightLevelInfo lightInfo{};
    uint32_t displaySize = sizeof(DisplayColourVolume);
    std::vector<uint8_t> displayVec(displaySize);
    if (mdcv) {
        displayColourVolume = mdcv->GetColourVolume();
        if (memcpy_s(displayVec.data(), displaySize, &displayColourVolume, displaySize) != EOK) {
            displayVec.resize(0);
        }
    }

    uint32_t lightInfoSize = sizeof(ContentLightLevelInfo);
    std::vector<uint8_t> lightInfoVec(lightInfoSize);
    if (clli) {
        lightInfo = clli->GetLightLevel();
        if (memcpy_s(lightInfoVec.data(), lightInfoSize, &lightInfo, lightInfoSize) != EOK) {
            lightInfoVec.resize(0);
        }
    }

    image->SetStaticMetadata(displayVec, lightInfoVec);
}

void HeifParser::ExtractGainmap(const std::vector<heif_item_id>& allItemIds)
{
    for (heif_item_id itemId: allItemIds) {
        // extract Image Item
        auto infe = GetInfeBox(itemId);
        if (!infe) {
            continue;
        }
        const std::string& itemType = infe->GetItemType();
        if (itemType == "it35") {
            ExtractIT35Metadata(itemId);
        }
        if (itemType == "tmap") {
            ExtractISOMetadata(itemId);
            ExtractGainmapImage(itemId);
        }
    }
}

HeifMetadataType HeifParser::ConvertItemNameToMetadataType(const std::string &itemName)
{
    for (const auto& info : HEIF_BLOB_INFOS) {
        if (itemName == info.itemName) {
            return info.type;
        }
    }
    return HeifMetadataType::UNKNOWN;
}

void HeifParser::ExtractBlobMetadata(const std::vector<heif_item_id>& allItemIds)
{
    for (heif_item_id itemId: allItemIds) {
        auto infe = GetInfeBox(itemId);
        if (!infe) {
            continue;
        }
        const std::string& itemType = infe->GetItemType();
        if (itemType == "mime") {
            HeifMetadataType type = ConvertItemNameToMetadataType(infe->GetItemName());
            if (type == HeifMetadataType::UNKNOWN) {
                continue;
            }
            std::vector<uint8_t> extendInfo;
            heif_error err = GetItemData(itemId, &(extendInfo));
            if (err != heif_error_ok || extendInfo.empty()) {
                continue;
            }
            if (primaryImage_ == nullptr) {
                continue;
            }
            primaryImage_->SetBlobMetadata(type, extendInfo);
        }
    }
}

void HeifParser::ExtractMovieImageProperties(std::shared_ptr<HeifImage> &image)
{
    if (stsdBox_) {
        uint32_t width = 0;
        uint32_t height = 0;
        stsdBox_->GetSampleEntryWidthHeight(0, width, height);
        //The software decoder writes the frame size carried by the SPS, so use the cropped SPS size
        //when the sample entry declares a smaller size, otherwise the frame buffer would be too small.
        uint32_t spsWidth = 0;
        uint32_t spsHeight = 0;
        if (GetHeifsDecoderImageSize(spsWidth, spsHeight) == heif_error_ok &&
            (spsWidth > width || spsHeight > height)) {
            IMAGE_LOGW("stsd size (%{public}u x %{public}u) < sps size (%{public}u x %{public}u), using sps size",
                width, height, spsWidth, spsHeight);
            width = spsWidth;
            height = spsHeight;
        }
        image->SetOriginalSize(width, height);
        auto av1c = std::dynamic_pointer_cast<HeifAv1CBox>(stsdBox_->GetAv1cBox());
        if (av1c) {
            auto pixelFormat = av1c->GetAVIFPixelFormat();
            image->SetDefaultPixelFormat(pixelFormat);
            if (pixelFormat == HeifPixelFormat::MONOCHROME) {
                image->SetDefaultColorFormat(HeifColorFormat::MONOCHROME);
            } else {
                image->SetDefaultColorFormat(HeifColorFormat::YCBCR);
            }
        }
    }
}

void HeifParser::ExtractImageProperties(std::shared_ptr<HeifImage> &image)
{
    heif_item_id itemId = image->GetItemId();

    auto ispe = GetProperty<HeifIspeBox>(itemId);
    if (ispe) {
        uint32_t width = ispe->GetWidth();
        uint32_t height = ispe->GetHeight();
        image->SetOriginalSize(width, height);
    }

    auto irot = GetProperty<HeifIrotBox>(itemId);
    if (irot) {
        image->SetRotateDegrees(irot->GetRotDegree());
    }

    auto imir = GetProperty<HeifImirBox>(itemId);
    if (imir) {
        image->SetMirrorDirection(imir->GetDirection());
    }

    auto colr = GetProperty<HeifColrBox>(itemId);
    if (colr) {
        auto profile = colr->GetColorProfile();
        image->SetColorProfile(profile);
    }

    auto pixi = GetProperty<HeifPixiBox>(itemId);
    if (pixi && pixi->GetChannelNum() == 1) {
        image->SetDefaultColorFormat(HeifColorFormat::MONOCHROME);
        image->SetDefaultPixelFormat(HeifPixelFormat::MONOCHROME);
    } else {
        image->SetDefaultColorFormat(HeifColorFormat::YCBCR);
        image->SetDefaultPixelFormat(HeifPixelFormat::UNDEFINED);
    }

    ExtractHvccImageProperties(image);

    auto av1c = GetProperty<HeifAv1CBox>(itemId);
    if (av1c) {
        auto pixelFormat = av1c->GetAVIFPixelFormat();
        image->SetDefaultPixelFormat(pixelFormat);
        image->SetDefaultColorFormat(HeifColorFormat::YCBCR);
    }
    ExtractDisplayData(image, itemId);
}

void HeifParser::ExtractHvccImageProperties(std::shared_ptr<HeifImage> &image)
{
    auto hvcc = GetProperty<HeifHvccBox>(image->GetItemId());
    CHECK_ERROR_RETURN(!hvcc);
    auto hvccConfig = hvcc->GetConfig();
    image->SetLumaBitNum(hvccConfig.bitDepthLuma);
    image->SetChromaBitNum(hvccConfig.bitDepthChroma);
    image->SetDefaultPixelFormat((HeifPixelFormat) hvccConfig.chromaFormat);

    auto nalArrays = hvcc->GetNalArrays();
    hvcc->ParserHvccColorRangeFlag(nalArrays);
    const HvccSpsConfig spsConfig = hvcc->GetSpsConfig();
    image->SetColorRangeFlag(static_cast<int>(spsConfig.videoRangeFlag));

    // The static image decode allocates its buffer from the primary item size. Use the cropped
    // SPS size when ispe declares a smaller size, otherwise the software decoder writes past it.
    if (image->IsPrimaryImage()) {
        uint32_t spsWidth = 0;
        uint32_t spsHeight = 0;
        if (CalcMaxSpsImageSize(hvcc, spsWidth, spsHeight)) {
            UpdateImageSizeFromSps(image, spsWidth, spsHeight);
        }
    }
}

void HeifParser::ExtractPrimaryIdenImageSize()
{
    CHECK_ERROR_RETURN(!primaryImage_ || GetItemType(primaryImage_->GetItemId()) != "iden");
    auto image = primaryImage_;
    std::set<heif_item_id> visited;
    while (image && GetItemType(image->GetItemId()) == "iden") {
        CHECK_ERROR_RETURN_LOG(visited.size() >= MAX_PRIMARY_IDEN_DEPTH, "primary iden depth exceeds limit");
        CHECK_ERROR_RETURN_LOG(!visited.insert(image->GetItemId()).second, "cyclic primary iden reference");
        std::shared_ptr<HeifImage> sourceImage;
        GetIdenImage(image->GetItemId(), sourceImage);
        image = sourceImage;
    }
    CHECK_ERROR_RETURN(!image || GetItemType(image->GetItemId()) != "hvc1");
    auto hvcc = GetProperty<HeifHvccBox>(image->GetItemId());
    CHECK_ERROR_RETURN(!hvcc);
    // Both allocation (primary item) and tile geometry (coded item) must cover the decoder output,
    // which is driven by any of the SPS NALs carried by the hvcC box.
    uint32_t spsWidth = 0;
    uint32_t spsHeight = 0;
    CHECK_ERROR_RETURN(!CalcMaxSpsImageSize(hvcc, spsWidth, spsHeight));
    UpdateImageSizeFromSps(primaryImage_, spsWidth, spsHeight);
    UpdateImageSizeFromSps(image, spsWidth, spsHeight);
}

void HeifParser::ExtractDerivedImageProperties()
{
    for (auto &pair: images_) {
        heif_item_id itemId = pair.first;
        auto infe = GetInfeBox(itemId);
        if (!infe || (infe->GetItemType() != "grid" && infe->GetItemType() != "iden")) {
            continue;
        }
        auto &image = pair.second;
        CHECK_ERROR_RETURN(!irefBox_);
        auto tileItemIds = irefBox_->GetReferences(itemId, BOX_TYPE_DIMG);
        if (tileItemIds.empty()) {
            continue;
        }
        auto tileImage = GetImage(tileItemIds[0]);
        if (tileImage == nullptr) {
            continue;
        }
        if (image->GetLumaBitNum() < 0) {
            image->SetLumaBitNum(tileImage->GetLumaBitNum());
        }
        if (image->GetChromaBitNum() < 0) {
            image->SetChromaBitNum(tileImage->GetChromaBitNum());
        }
        if (image->GetDefaultPixelFormat() == HeifPixelFormat::UNDEFINED) {
            image->SetDefaultPixelFormat(tileImage->GetDefaultPixelFormat());
        }
        if (image->GetDefaultColorFormat() == HeifColorFormat::UNDEDEFINED) {
            image->SetDefaultColorFormat(tileImage->GetDefaultColorFormat());
        }
    }
}

void HeifParser::ExtractThumbnailImage(std::shared_ptr<HeifImage> &thumbnailImage, const HeifIrefBox::Reference &ref)
{
    std::vector<heif_item_id> toItemIds = ref.toItemIds;
    if (toItemIds.empty()) {
        return;
    }
    heif_item_id masterItemId = toItemIds[0];
    if (masterItemId == thumbnailImage->GetItemId()) {
        return;
    }
    auto masterImage = GetImage(masterItemId);
    if (!masterImage) {
        return;
    }
    for (const auto &thumb : thumbnailImage->GetThumbnailImages()) {
        if (thumb == masterImage) {
            return;
        }
    }
    CHECK_ERROR_RETURN_LOG(IsImageReachable(thumbnailImage, masterImage),
        "cyclic thumbnail reference, master:%{public}u", masterItemId);

    thumbnailImage->SetThumbnailImage(masterItemId);
    masterImage->AddThumbnailImage(thumbnailImage);
}

void HeifParser::ExtractAuxImage(std::shared_ptr<HeifImage> &auxImage, const HeifIrefBox::Reference &ref)
{
    std::vector<heif_item_id> toItemIds = ref.toItemIds;
    if (toItemIds.empty()) {
        return;
    }
    heif_item_id masterItemId = toItemIds[0];
    heif_item_id auxItemId = auxImage->GetItemId();
    if (masterItemId == auxItemId) {
        return;
    }
    auto masterImage = GetImage(masterItemId);
    if (!masterImage) {
        return;
    }
    std::shared_ptr<HeifAuxcBox> auxc = GetProperty<HeifAuxcBox>(auxItemId);
    if (!auxc) {
        return;
    }

    if (auxc->GetAuxType() == HEIF_AUXTTYPE_ID_FRAGMENT_MAP) {
        ExtractFragmentMetadata(auxItemId);
    }
    CHECK_ERROR_RETURN_LOG(IsImageReachable(auxImage, masterImage),
        "cyclic aux image reference, master:%{public}u", masterItemId);
    auxImage->SetAuxImage(masterItemId, auxc->GetAuxType());
    masterImage->AddAuxImage(auxImage);
}

void HeifParser::ExtractGainmapImage(const heif_item_id& tmapId)
{
    CHECK_ERROR_RETURN(!irefBox_);
    std::vector<const HeifIrefBox::Reference *> references = irefBox_->GetReferencesFrom(tmapId);
    for (const HeifIrefBox::Reference *ref : references) {
        uint32_t type = ref->box.GetBoxType();
        if (type != BOX_TYPE_DIMG) {
            continue;
        }
        heif_item_id fromItemId = ref->fromItemId;
        auto fromItemInfeBox = GetInfeBox(fromItemId);
        if (fromItemInfeBox == nullptr) {
            continue;
        }
        if (fromItemInfeBox->GetItemType() != "tmap") {
            return;
        }
        std::vector<heif_item_id> toItemIds = ref->toItemIds;
        const size_t tmapToItemSize = 2;
        if (toItemIds.size() != tmapToItemSize) {
            return;
        }
        const uint8_t baseIndex = 0;
        const uint8_t gainmapIndex = 1;
        heif_item_id baseId = toItemIds[baseIndex];
        CHECK_ERROR_RETURN(!primaryImage_);
        if (baseId != primaryImage_->GetItemId()) {
            return;
        }
        heif_item_id gainmapId = toItemIds[gainmapIndex];
        auto gainmapImage = GetImage(gainmapId);
        CHECK_ERROR_RETURN(!gainmapImage);
        CHECK_ERROR_RETURN_LOG(IsImageReachable(gainmapImage, primaryImage_),
            "cyclic gainmap reference, gainmap:%{public}u", gainmapId);
        gainmapImage->SetGainmapMasterImage(baseId);
        gainmapImage->SetTmapBoxId(tmapId);
        if (primaryImage_ != nullptr) {
            primaryImage_->AddGainmapImage(gainmapImage);
            primaryImage_->SetTmapBoxId(tmapId);
        }
    }
}

void HeifParser::ExtractNonMasterImages()
{
    CHECK_ERROR_RETURN(!irefBox_);
    for (auto &pair: images_) {
        auto &image = pair.second;
        std::vector<const HeifIrefBox::Reference *> references =
            irefBox_->GetReferencesFrom(image->GetItemId());
        for (const HeifIrefBox::Reference *ref : references) {
            uint32_t type = ref->box.GetBoxType();
            if (type == BOX_TYPE_THMB) {
                ExtractThumbnailImage(image, *ref);
            } else if (type == BOX_TYPE_AUXL) {
                ExtractAuxImage(image, *ref);
            }
        }
    }
}

void HeifParser::ExtractMetadata(const std::vector<heif_item_id> &allItemIds)
{
    CHECK_ERROR_RETURN(!irefBox_);

    size_t totalMetadataSize = 0;
    for (heif_item_id metadataItemId: allItemIds) {
        std::vector<heif_item_id> toItemIds = irefBox_->GetReferences(metadataItemId, BOX_TYPE_CDSC);
        if (toItemIds.empty()) {
            continue;
        }
        heif_item_id masterImageId = toItemIds[0];
        if (masterImageId == metadataItemId) {
            continue;
        }
        auto masterImage = GetImage(masterImageId);
        if (!masterImage) {
            continue;
        }

        std::shared_ptr<HeifMetadata> metadata = std::make_shared<HeifMetadata>();
        metadata->itemId = metadataItemId;
        metadata->itemType = GetItemType(metadataItemId);
        metadata->contentType = GetItemContentType(metadataItemId);
        metadata->itemUriType = GetItemUriType(metadataItemId);
        auto infeBox = GetInfeBox(metadataItemId);
        if (infeBox != nullptr) {
            metadata->itemName = infeBox->GetItemName();
        }
        heif_error err = GetItemData(metadataItemId, &(metadata->mData));
        if (err != heif_error_ok) {
            metadata.reset();
            continue;
        }
        // Metadata is kept for the whole decoder lifetime and every item allocates its own copy, so
        // bound one item and the accumulated size to keep a small file from pinning a lot of memory.
        size_t itemSize = metadata->mData.size();
        if (itemSize > MAX_METADATA_ITEM_SIZE || HasOverflowedSizeT(totalMetadataSize, itemSize) ||
            totalMetadataSize + itemSize > MAX_TOTAL_METADATA_SIZE) {
            IMAGE_LOGE("metadata item %{public}u too large, size=%{public}zu, total=%{public}zu",
                metadataItemId, itemSize, totalMetadataSize);
            metadata.reset();
            continue;
        }
        totalMetadataSize += itemSize;
        masterImage->AddMetadata(metadata);
    }
}

std::shared_ptr<HeifImage> HeifParser::GetImage(heif_item_id itemId)
{
    auto iter = images_.find(itemId);
    if (iter == images_.end()) {
        return nullptr;
    }
    return iter->second;
}

std::shared_ptr<HeifImage> HeifParser::GetPrimaryImage()
{
    return primaryImage_;
}

std::shared_ptr<HeifImage> HeifParser::GetGainmapImage()
{
    return primaryImage_ != nullptr ? primaryImage_->GetGainmapImage() : nullptr;
}

std::shared_ptr<HeifMetadata> HeifParser::ExtractXmpMetadata(const std::shared_ptr<HeifImage>& image)
{
    if (image == nullptr) {
        IMAGE_LOGE("ExtractXmpMetadata image is nullptr");
        return nullptr;
    }
    const auto& allMetadata = image->GetAllMetadata();
    for (const auto& meta : allMetadata) {
        if (meta->itemType == "mime" &&
            (meta->itemName == XMP_METADATA_ITEM_NAME || meta->contentType == XMP_CONTENT_TYPE)) {
            IMAGE_LOGI("ExtractXmpMetadata matched XMP metadata, mData size=%{public}zu", meta->mData.size());
            return meta;
        }
    }
    IMAGE_LOGD("ExtractXmpMetadata no XMP metadata found");
    return nullptr;
}

std::shared_ptr<HeifImage> HeifParser::GetAuxiliaryMapImage(const std::string type)
{
    CHECK_ERROR_RETURN_RET(!primaryImage_, nullptr);
    auto auxImages = primaryImage_->GetAuxImages();
    for (auto image : auxImages) {
        if (image->GetAuxImageType() == type) {
            return image;
        }
    }
    return nullptr;
}

std::shared_ptr<HeifImage> HeifParser::GetTmapImage()
{
    return tmapImage_;
}

std::shared_ptr<HeifImage> HeifParser::GetAnimationImage()
{
    return animationImage_;
}

heif_item_id HeifParser::GetNextItemId() const
{
    heif_item_id max_id = 0;
    for (const auto& infe: infeBoxes_) {
        max_id = std::max(max_id, infe.second->GetItemId());
    }
    return max_id + 1;
}

std::shared_ptr<HeifInfeBox> HeifParser::AddItem(const char *itemType, bool hidden)
{
    heif_item_id newItemId = GetNextItemId();
    auto newInfe = std::make_shared<HeifInfeBox>(newItemId, itemType, false);
    newInfe->SetHidden(hidden);
    infeBoxes_[newItemId] = newInfe;
    CHECK_ERROR_RETURN_RET(!iinfBox_, nullptr);
    iinfBox_->AddChild(newInfe);
    return newInfe;
}

void HeifParser::AddIspeProperty(heif_item_id itemId, uint32_t width, uint32_t height)
{
    auto ispe = std::make_shared<HeifIspeBox>();
    ispe->SetDimension(width, height);
    AddProperty(itemId, ispe, false);
}

heif_property_id HeifParser::AddProperty(heif_item_id itemId, const std::shared_ptr<HeifBox>& property, bool essential)
{
    CHECK_ERROR_RETURN_RET((!ipcoBox_ || !ipmaBox_), 0);

    int index = ipcoBox_->AddChild(property);
    ipmaBox_->AddProperty(itemId, PropertyAssociation{essential, uint16_t(index + 1)});
    return index + 1;
}

void HeifParser::AddPixiProperty(heif_item_id itemId, uint8_t c1, uint8_t c2, uint8_t c3)
{
    auto pixi = std::make_shared<HeifPixiBox>();
    pixi->AddBitNum(c1);
    pixi->AddBitNum(c2);
    pixi->AddBitNum(c3);
    AddProperty(itemId, pixi, false);
}


void HeifParser::AddHvccProperty(heif_item_id itemId)
{
    auto hvcC = std::make_shared<HeifHvccBox>();
    AddProperty(itemId, hvcC, true);
}

heif_error HeifParser::AppendHvccNalData(heif_item_id itemId, const std::vector<uint8_t> &data)
{
    auto hvcc = GetProperty<HeifHvccBox>(itemId);
    if (!hvcc) {
        return heif_error_no_hvcc;
    }
    if (data.empty()) {
        return heif_error_ok;
    }
    hvcc->AppendNalData(data);
    return heif_error_ok;
}

heif_error HeifParser::SetHvccConfig(heif_item_id itemId, const HvccConfig &config)
{
    auto hvcc = GetProperty<HeifHvccBox>(itemId);
    if (!hvcc) {
        return heif_error_no_hvcc;
    }
    hvcc->SetConfig(config);
    return heif_error_ok;
}

void HeifParser::AppendIlocData(heif_item_id itemId, const std::vector<uint8_t> &data, uint8_t construction_method)
{
    CHECK_ERROR_RETURN(!ilocBox_);
    ilocBox_->AppendData(itemId, data, construction_method);
}

void HeifParser::SetPrimaryItemId(heif_item_id itemId)
{
    CHECK_ERROR_RETURN(!pitmBox_);
    pitmBox_->SetItemId(itemId);
}

void HeifParser::AddReference(heif_item_id fromItemId, uint32_t type, const std::vector<heif_item_id> &toItemIds)
{
    if (!irefBox_) {
        irefBox_ = std::make_shared<HeifIrefBox>();
        if (metaBox_) {
            metaBox_->AddChild(irefBox_);
        }
    }
    irefBox_->AddReferences(fromItemId, type, toItemIds);
}

void HeifParser::SetAuxcProperty(heif_item_id itemId, const std::string &type)
{
    auto auxC = std::make_shared<HeifAuxcBox>();
    auxC->SetAuxType(type);
    AddProperty(itemId, auxC, true);
}

void HeifParser::SetColorProfile(heif_item_id itemId, const std::shared_ptr<const HeifColorProfile> &profile)
{
    auto colr = std::make_shared<HeifColrBox>();
    colr->SetColorProfile(profile);
    AddProperty(itemId, colr, false);
}

heif_error HeifParser::CheckExtentData()
{
    CHECK_ERROR_RETURN_RET(!ilocBox_, heif_error_ok);
    const std::vector<HeifIlocBox::Item>& items = ilocBox_->GetItems();
    for (const HeifIlocBox::Item& item: items) {
        heif_error err = ilocBox_->ReadToExtentData(const_cast<HeifIlocBox::Item &>(item), inputStream_, idatBox_);
        CHECK_ERROR_RETURN_RET(err != heif_error_ok, err);
    }
    return heif_error_ok;
}

void HeifParser::SetPrimaryImage(const std::shared_ptr<HeifImage> &image)
{
    CHECK_ERROR_RETURN_LOG(!image, "image pointer is nullptr");
    if (primaryImage_) {
        if (primaryImage_->GetItemId() == image->GetItemId()) {
            return;
        }
        primaryImage_->SetPrimaryImage(false);
    }
    primaryImage_ = image;
    image->SetPrimaryImage(true);
    SetPrimaryItemId(image->GetItemId());
}

uint32_t HeifParser::GetExifHeaderOffset(const uint8_t *data, uint32_t size)
{
    uint32_t offset = 0;
    const int endianSize = 4;
    while (offset + endianSize < static_cast<unsigned int>(size)) {
        if (!memcmp(data + offset, "MM\0*", endianSize) || !memcmp(data + offset, "II*\0", endianSize)) {
            return offset;
        }
        offset++;
    }
    return offset;
}

heif_error HeifParser::SetExifMetadata(const std::shared_ptr<HeifImage> &image, const uint8_t *data, uint32_t size)
{
    if (size > HEIF_MAX_EXIF_SIZE) {
        return heif_invalid_exif_data;
    }
    uint32_t offset = GetExifHeaderOffset(data, size);
    if (offset >= size) {
        return heif_invalid_exif_data;
    }

    std::vector<uint8_t> content;
    content.resize(size + UINT32_BYTES_NUM);
    std::string offsetFourcc = code_to_fourcc(offset);
    for (int index = 0; index < UINT32_BYTES_NUM; ++index) {
        content[index] = (uint8_t)offsetFourcc[index];
    }
    int32_t ret = memcpy_s(content.data() + UINT32_BYTES_NUM, size, data, size);
        CHECK_ERROR_RETURN_RET(ret != EOK, heif_invalid_exif_data);
    return SetMetadata(image, content, "Exif", nullptr);
}

heif_error HeifParser::UpdateExifMetadata(const std::shared_ptr<HeifImage> &master_image, const uint8_t *data,
                                          uint32_t size, heif_item_id itemId)
{
    if (size > HEIF_MAX_EXIF_SIZE) {
        return heif_invalid_exif_data;
    }
    uint32_t offset = GetExifHeaderOffset(data, size);
    if (offset >= static_cast<unsigned int>(size)) {
        return heif_invalid_exif_data;
    }

    std::vector<uint8_t> content;
    content.resize(size + UINT32_BYTES_NUM);
    std::string offsetFourcc = code_to_fourcc(offset);
    for (int index = 0; index < UINT32_BYTES_NUM; ++index) {
        content[index] = (uint8_t)offsetFourcc[index];
    }

    int32_t ret = memcpy_s(content.data() + UINT32_BYTES_NUM, size, data, size);
    CHECK_ERROR_RETURN_RET(ret != EOK, heif_invalid_exif_data);

    uint8_t construction_method = GetConstructMethod(itemId);

    CHECK_ERROR_RETURN_RET(!ilocBox_, heif_error_no_iloc);
    return ilocBox_->UpdateData(itemId, content, construction_method);
}

heif_error HeifParser::SetMetadata(const std::shared_ptr<HeifImage> &image, const std::vector<uint8_t> &data,
                                   const char *item_type, const char *content_type)
{
    auto metadataInfe = AddItem(item_type, true);
    CHECK_ERROR_RETURN_RET(!metadataInfe, heif_invalid_exif_data);
    if (content_type != nullptr) {
        metadataInfe->SetContentType(content_type);
    }

    heif_item_id metadataItemId = metadataInfe->GetItemId();
    heif_item_id imageItemId = image->GetItemId();
    AddReference(metadataItemId, BOX_TYPE_CDSC, {imageItemId});

    // store metadata in mdat
    AppendIlocData(metadataItemId, data, 0);
    return heif_error_ok;
}

heif_error HeifParser::SetXmpMetadata(const std::shared_ptr<HeifImage> &master_image, const uint8_t *data,
                                      uint32_t size)
{
    CHECK_ERROR_RETURN_RET(master_image == nullptr || data == nullptr || size == 0, heif_invalid_xmp_data);
    std::vector<uint8_t> content(data, data + size);
    // Create XMP metadata item with itemType="mime", contentType/itemName="application/rdf+xml"
    auto metadataInfe = AddItem("mime", true);
    CHECK_ERROR_RETURN_RET(!metadataInfe, heif_invalid_xmp_data);
    metadataInfe->SetContentType(XMP_CONTENT_TYPE);
    metadataInfe->SetItemName(XMP_METADATA_ITEM_NAME);

    heif_item_id metadataItemId = metadataInfe->GetItemId();
    heif_item_id imageItemId = master_image->GetItemId();
    AddReference(metadataItemId, BOX_TYPE_CDSC, {imageItemId});
    AppendIlocData(metadataItemId, content, 0);
    return heif_error_ok;
}

heif_error HeifParser::UpdateXmpMetadata(const std::shared_ptr<HeifImage> &master_image, const uint8_t *data,
                                         uint32_t size, heif_item_id itemId)
{
    CHECK_ERROR_RETURN_RET(master_image == nullptr || data == nullptr || size == 0, heif_invalid_xmp_data);
    std::vector<uint8_t> content(data, data + size);
    uint8_t construction_method = GetConstructMethod(itemId);
    CHECK_ERROR_RETURN_RET(!ilocBox_, heif_error_no_iloc);
    return ilocBox_->UpdateData(itemId, content, construction_method);
}

uint8_t HeifParser::GetConstructMethod(const heif_item_id &id)
{
    CHECK_ERROR_RETURN_RET(!ilocBox_, 0);
    auto items = ilocBox_->GetItems();
    for (const auto &item: items) {
        if (item.itemId == id) {
            return item.constructionMethod;
        }
    }

    // CONSTRUCTION_METHOD_FILE_OFFSET 0
    return 0;
}

void HeifParser::SetTiffOffset()
{
    if (tiffOffset_ != 0) {
        return;
    }
    if (GetPrimaryImage() == nullptr) {
        return;
    }
    auto metadataList = GetPrimaryImage()->GetAllMetadata();
    heif_item_id exifId = 0;
    for (auto metadata : metadataList) {
        if (metadata && metadata->itemType == EXIF_ID) {
            exifId = metadata->itemId;
            break;
        }
    }
    if (exifId == 0) {
        return;
    }

    if (!HasItemId(exifId)) {
        return;
    }

    CHECK_ERROR_RETURN(!ilocBox_);

    auto items = ilocBox_->GetItems();
    const HeifIlocBox::Item *ilocItem = nullptr;
    for (const auto &item: items) {
        if (item.itemId == exifId) {
            ilocItem = &item;
            break;
        }
    }
    if (!ilocItem) {
        return;
    }

    tiffOffset_ = ilocItem->baseOffset;
    if (!ilocItem->extents.empty()) {
        tiffOffset_ += ilocItem->extents[0].offset;
    }
}

heif_error HeifParser::AssembleMovieBoxes()
{
    mvhdBox_ = moovBox_->GetChild<HeifMvhdBox>(BOX_TYPE_MVHD);
    CHECK_ERROR_RETURN_RET(!mvhdBox_, heif_error_no_mvhd);
    trakBox_ = moovBox_->GetChild<HeifTrakBox>(BOX_TYPE_TRAK);
    CHECK_ERROR_RETURN_RET(!trakBox_, heif_error_no_trak);
    tkhdBox_ = trakBox_->GetChild<HeifTkhdBox>(BOX_TYPE_TKHD);
    CHECK_ERROR_RETURN_RET(!tkhdBox_, heif_error_no_tkhd);
    mdiaBox_ = trakBox_->GetChild<HeifMdiaBox>(BOX_TYPE_MDIA);
    CHECK_ERROR_RETURN_RET(!mdiaBox_, heif_error_no_mdia);
    mdhdBox_ = mdiaBox_->GetChild<HeifMdhdBox>(BOX_TYPE_MDHD);
    CHECK_ERROR_RETURN_RET(!mdhdBox_, heif_error_no_mdhd);
    hdlrBox_ = mdiaBox_->GetChild<HeifHdlrBox>(BOX_TYPE_HDLR);
    CHECK_ERROR_RETURN_RET(!hdlrBox_, heif_error_no_hdlr);
    minfBox_ = mdiaBox_->GetChild<HeifMinfBox>(BOX_TYPE_MINF);
    CHECK_ERROR_RETURN_RET(!minfBox_, heif_error_no_minf);
    vmhdBox_ = minfBox_->GetChild<HeifVmhdBox>(BOX_TYPE_VMHD);
    CHECK_ERROR_RETURN_RET(!vmhdBox_, heif_error_no_vmhd);
    dinfBox_ = minfBox_->GetChild<HeifDinfBox>(BOX_TYPE_DINF);
    CHECK_ERROR_RETURN_RET(!dinfBox_, heif_error_no_dinf);
    stblBox_ = minfBox_->GetChild<HeifStblBox>(BOX_TYPE_STBL);
    CHECK_ERROR_RETURN_RET(!stblBox_, heif_error_no_stbl);
    drefBox_ = dinfBox_->GetChild<HeifDrefBox>(BOX_TYPE_DREF);
    CHECK_ERROR_RETURN_RET(!drefBox_, heif_error_no_dref);
    stsdBox_ = stblBox_->GetChild<HeifStsdBox>(BOX_TYPE_STSD);
    CHECK_ERROR_RETURN_RET(!stsdBox_, heif_error_no_stsd);
    sttsBox_ = stblBox_->GetChild<HeifSttsBox>(BOX_TYPE_STTS);
    CHECK_ERROR_RETURN_RET(!sttsBox_, heif_error_no_stts);
    stscBox_ = stblBox_->GetChild<HeifStscBox>(BOX_TYPE_STSC);
    CHECK_ERROR_RETURN_RET(!stscBox_, heif_error_no_stsc);
    stcoBox_ = stblBox_->GetChild<HeifStcoBox>(BOX_TYPE_STCO);
    CHECK_ERROR_RETURN_RET(!stcoBox_, heif_error_no_stco);
    stszBox_ = stblBox_->GetChild<HeifStszBox>(BOX_TYPE_STSZ);
    CHECK_ERROR_RETURN_RET(!stszBox_, heif_error_no_stsz);
    stssBox_ = stblBox_->GetChild<HeifStssBox>(BOX_TYPE_STSS);
    ParseHeifsStaticImageBox();
    return heif_error_ok;
}

void HeifParser::ParseHeifsStaticImageBox()
{
    if (metaBox_) {
        ilocBox_ = metaBox_->GetChild<HeifIlocBox>(BOX_TYPE_ILOC);
        pitmBox_ = metaBox_->GetChild<HeifPtimBox>(BOX_TYPE_PITM);
        iinfBox_ = metaBox_->GetChild<HeifIinfBox>(BOX_TYPE_IINF);
        irefBox_ = metaBox_->GetChild<HeifIrefBox>(BOX_TYPE_IREF);
        iprpBox_ = metaBox_->GetChild<HeifIprpBox>(BOX_TYPE_IPRP);
        idatBox_ = metaBox_->GetChild<HeifIdatBox>(BOX_TYPE_IDAT);
    }
    if (iinfBox_) {
        std::vector<std::shared_ptr<HeifInfeBox>> infes = iinfBox_->GetChildren<HeifInfeBox>(BOX_TYPE_INFE);
        for (auto &infe: infes) {
            infeBoxes_.insert(std::make_pair(infe->GetItemId(), infe));
        }
    }
    if (iprpBox_) {
        ipcoBox_ = iprpBox_->GetChild<HeifIpcoBox>(BOX_TYPE_IPCO);
        std::vector<std::shared_ptr<HeifIpmaBox>> ipmas = iprpBox_->GetChildren<HeifIpmaBox>(BOX_TYPE_IPMA);
        if (!ipmas.empty()) {
            ipmaBox_ = std::make_shared<HeifIpmaBox>();
            for (auto &ipma : ipmas) {
                ipmaBox_->MergeImpaBoxes(*ipma);
            }
        }
    }
}

heif_error HeifParser::IsHeifsImage(bool &isHeifs) const
{
    CHECK_ERROR_RETURN_RET(!ftypBox_ || ftypBox_->GetMajorBrand() != HEIF_BRAND_TYPE_MSF1,
        heif_error_invalid_major_brand);
    CHECK_ERROR_RETURN_RET(!hdlrBox_ || hdlrBox_->GetHandlerType() != HANDLER_TYPE_PICT, heif_error_invalid_handler);
    isHeifs = true;
    return heif_error_ok;
}

heif_error HeifParser::GetHeifsFrameCount(uint32_t &sampleCount) const
{
    bool isHeifs = false;
    if (IsHeifsImage(isHeifs) != heif_error_ok || !isHeifs) {
        return heif_error_not_heifs;
    }
    CHECK_ERROR_RETURN_RET(!stszBox_, heif_error_no_stsz);
    sampleCount = stszBox_->GetSampleCount();
    return heif_error_ok;
}

heif_error HeifParser::GetHeifsMovieFrameData(uint32_t index, std::vector<uint8_t> &dest, bool isStatic)
{
    CHECK_ERROR_RETURN_RET(!stsdBox_, heif_error_no_stsd);
    auto hvcc = std::dynamic_pointer_cast<HeifHvccBox>(stsdBox_->GetHvccBox(0));
    CHECK_ERROR_RETURN_RET(!hvcc, heif_error_no_hvcc);
    if (isStatic && primaryImage_) {
        return GetItemData(primaryImage_->GetItemId(), &dest, heif_header_option::heif_header_data);
    }
    if (index == 0) {
        CHECK_ERROR_RETURN_RET(!hvcc->GetHeaders(&dest), heif_error_item_data_not_found);
    }

    return GetHeifsFrameData(index, dest);
}

heif_error HeifParser::GetHeifsFrameData(uint32_t index, std::vector<uint8_t> &dest)
{
    uint32_t chunkOffset = 0;
    CHECK_ERROR_RETURN_RET(!stcoBox_, heif_error_no_stco);
    heif_error res = stcoBox_->GetChunkOffset(0, chunkOffset);
    if (res != heif_error_ok) {
        return res;
    }
    CHECK_ERROR_RETURN_RET(!stszBox_, heif_error_no_stsz);
    uint32_t sampleSize = 0;
    res = stszBox_->GetSampleSize(index, sampleSize);
    if (res != heif_error_ok) {
        return res;
    }
    size_t oldSize = dest.size();
    CHECK_ERROR_RETURN_RET(HasOverflowedSizeT(static_cast<size_t>(sampleSize), oldSize), heif_error_add_overflow);
    size_t newSize = static_cast<size_t>(sampleSize) + oldSize;
    if (newSize > HEIF_MAX_SAMPLE_SIZE) {
        return heif_error_sample_size_too_large;
    }
    dest.resize(newSize);
    uint32_t preSampleSize = 0;
    res = GetPreSampleSize(index, preSampleSize);
    if (res != heif_error_ok) {
        return res;
    }
    if (!inputStream_) {
        return heif_error_eof;
    }
    if (HasOverflowed(chunkOffset, preSampleSize) || !inputStream_->Seek(chunkOffset + preSampleSize)) {
        return heif_error_eof;
    }
    if (!inputStream_->Read(reinterpret_cast<char*>(dest.data()) + oldSize, static_cast<size_t>(sampleSize))) {
        return heif_error_eof;
    }
    return heif_error_ok;
}

heif_error HeifParser::GetHeifsDelayTime(uint32_t index, int32_t &value) const
{
    CHECK_ERROR_RETURN_RET(!sttsBox_, heif_error_no_stts);
    CHECK_ERROR_RETURN_RET(!mdhdBox_, heif_error_no_mdhd);
    uint32_t timeScale = mdhdBox_->GetTimescale();
    uint32_t sampleDelta = 0;
    bool cond = timeScale == 0 || sttsBox_->GetSampleDelta(index, sampleDelta) != heif_error_ok;
    CHECK_ERROR_RETURN_RET(cond, heif_error_item_data_not_found);

    cond = sampleDelta > static_cast<uint32_t>((std::numeric_limits<int32_t>::max()) / MS_PER_SECOND);
    CHECK_ERROR_RETURN_RET(cond, heif_error_invalid_stts);

    value = static_cast<int32_t>((sampleDelta * MS_PER_SECOND) / timeScale);
    return heif_error_ok;
}

heif_error HeifParser::GetPreSampleSize(uint32_t index, uint32_t &preSampleSize)
{
    CHECK_ERROR_RETURN_RET(!stszBox_, heif_error_no_stsz);
    for (uint32_t i = 0; i < index; i++) {
        uint32_t sampleSize = 0;
        auto res = stszBox_->GetSampleSize(i, sampleSize);
        CHECK_ERROR_RETURN_RET(res != heif_error_ok, res);
        CHECK_ERROR_RETURN_RET(HasOverflowed(preSampleSize, sampleSize), heif_error_add_overflow);
        preSampleSize += sampleSize;
    }
    return heif_error_ok;
}

heif_error HeifParser::GetHeifsGroupFrameInfo(uint32_t index, HeifsFrameGroup &frameGroup)
{
    if (!stssBox_) {
        frameGroup.beginFrameIndex = index;
        CHECK_ERROR_RETURN_RET(HasOverflowed(index, FRAME_INDEX_DELTA), heif_error_add_overflow);
        frameGroup.endFrameIndex = index + FRAME_INDEX_DELTA;
        return heif_error_ok;
    }
    std::vector<uint32_t> sampleNumbers;
    auto ret = stssBox_->GetSampleNumbers(sampleNumbers);
    CHECK_ERROR_RETURN_RET(ret != heif_error_ok, ret);
    uint32_t beginFrameIndex = 0;
    uint32_t endFrameIndex = 0;
    uint32_t frameCount = 0;
    bool isHeifs = false;
    ret = IsHeifsImage(isHeifs);
    if (ret == heif_error_ok && isHeifs) {
        ret = GetHeifsFrameCount(frameCount);
    } else if (IsAvisImage()) {
        ret = GetAvisFrameCount(frameCount);
    }
    CHECK_ERROR_RETURN_RET(ret != heif_error_ok, ret);
    CHECK_ERROR_RETURN_RET(HasOverflowed(frameCount, FRAME_INDEX_DELTA), heif_error_add_overflow);
    sampleNumbers.emplace_back(frameCount + FRAME_INDEX_DELTA);
    for (size_t i = 0; i < sampleNumbers.size(); i++) {
        CHECK_ERROR_RETURN_RET(sampleNumbers[i] < FRAME_INDEX_DELTA, heif_error_add_overflow);
        uint32_t keyFrameIndex = sampleNumbers[i] - FRAME_INDEX_DELTA;
        if (index >= keyFrameIndex) {
            beginFrameIndex = keyFrameIndex;
        } else {
            endFrameIndex = keyFrameIndex;
            break;
        }
    }
    frameGroup.beginFrameIndex = beginFrameIndex;
    frameGroup.endFrameIndex = endFrameIndex;
    return heif_error_ok;
}

bool HeifParser::IsNeedDecodeHeifsStaticImage() const
{
    CHECK_ERROR_RETURN_RET(!pitmBox_ || !ilocBox_ || !stcoBox_, false);
    uint64_t ilocOffset = 0;
    if (ilocBox_->GetPrimaryImageFileOffset(pitmBox_->GetItemId(), ilocOffset, idatBox_) != heif_error_ok) {
        return false;
    }
    uint32_t stcoOffset = 0;
    if (stcoBox_->GetChunkOffset(0, stcoOffset) != heif_error_ok) {
        return false;
    }
    return static_cast<uint64_t>(stcoOffset) != ilocOffset;
}

bool HeifParser::IsAvisImage() const
{
    CHECK_ERROR_RETURN_RET(!ftypBox_ || ftypBox_->GetMajorBrand() != AVIF_BRAND_TYPE_AVIS, false);
    CHECK_ERROR_RETURN_RET(!hdlrBox_ || hdlrBox_->GetHandlerType() != HANDLER_TYPE_PICT, false);
    return true;
}

bool HeifParser::IsSupportedAvifPixel(HeifPixelFormat format, AvifBitDepth bitDepth) const
{
    if (format == HeifPixelFormat::YUV420 && (bitDepth == AvifBitDepth::Bit_8 || bitDepth == AvifBitDepth::Bit_10)) {
        return true;
    }
    return false;
}

heif_error HeifParser::GetAVIFItemData(const HeifIlocBox::Item *ilocItem, std::shared_ptr<HeifAv1CBox> av1c,
                                       std::vector<uint8_t> *out) const
{
    CHECK_ERROR_RETURN_RET(!ilocBox_, heif_error_no_iloc);
    CHECK_ERROR_RETURN_RET(!av1c, heif_error_no_av1c);
    CHECK_ERROR_RETURN_RET(!out, heif_error_eof);
    const auto &header = av1c->GetHeaders();
    out->insert(out->begin(), header.begin(), header.end());
    return ilocBox_->ReadData(*ilocItem, inputStream_, idatBox_, out);
}

AvifBitDepth HeifParser::GetAvifBitDepth(bool isAnimation) const
{
    std::shared_ptr<HeifAv1CBox> av1c;
    if (isAnimation) {
        CHECK_ERROR_RETURN_RET_LOG(!stsdBox_, AvifBitDepth::UNKNOWN, "%{public}s no stsd box", __func__);
        av1c = std::dynamic_pointer_cast<HeifAv1CBox>(stsdBox_->GetAv1cBox());
    } else {
        CHECK_ERROR_RETURN_RET_LOG(!primaryImage_, AvifBitDepth::UNKNOWN, "%{public}s no primary image.", __func__);
        av1c = GetProperty<HeifAv1CBox>(primaryImage_->GetItemId());
    }
    CHECK_ERROR_RETURN_RET_LOG(!av1c, AvifBitDepth::UNKNOWN, "%{public}s no av1c box", __func__);
    return av1c->GetBitDepth();
}

heif_error HeifParser::GetAvisFrameData(uint32_t index, std::vector<uint8_t> &dest)
{
    CHECK_ERROR_RETURN_RET(!stsdBox_, heif_error_no_stsd);
    auto av1c = std::dynamic_pointer_cast<HeifAv1CBox>(stsdBox_->GetAv1cBox());
    CHECK_ERROR_RETURN_RET(!av1c, heif_error_no_av1c);
    return GetHeifsFrameData(index, dest);
}

bool HeifParser::isSequenceMajorBrand() const
{
    CHECK_ERROR_RETURN_RET(!ftypBox_, false);
    uint32_t majorBrand = ftypBox_->GetMajorBrand();
    return majorBrand == HEIF_BRAND_TYPE_MSF1 || majorBrand == AVIF_BRAND_TYPE_AVIS;
}

heif_error HeifParser::GetAvisFrameCount(uint32_t &sampleCount) const
{
    if (!IsAvisImage()) {
        return heif_error_not_avis;
    }
    CHECK_ERROR_RETURN_RET(!stszBox_, heif_error_no_stsz);
    sampleCount = stszBox_->GetSampleCount();
    return heif_error_ok;
}

uint32_t HeifParser::GetHeifsCanvasPixelWidthHeight(uint32_t index, uint32_t &width, uint32_t &height)
{
    CHECK_ERROR_RETURN_RET(!stsdBox_, heif_error_no_stsd);
    return stsdBox_->GetSampleEntryWidthHeight(index, width, height);
}

heif_error HeifParser::GetHeifsDecoderImageSize(uint32_t &width, uint32_t &height)
{
    width = 0;
    height = 0;
    CHECK_ERROR_RETURN_RET(!stsdBox_, heif_error_no_stsd);
    auto hvcc = std::dynamic_pointer_cast<HeifHvccBox>(stsdBox_->GetHvccBox(0));
    CHECK_ERROR_RETURN_RET(!hvcc, heif_error_no_hvcc);
    CHECK_ERROR_RETURN_RET(!CalcMaxSpsImageSize(hvcc, width, height), heif_error_invalid_data);
    return heif_error_ok;
}

} // namespace ImagePlugin
} // namespace OHOS
