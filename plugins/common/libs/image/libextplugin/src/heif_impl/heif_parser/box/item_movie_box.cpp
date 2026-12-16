/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "box/item_movie_box.h"
#include "image_log.h"

#include <algorithm>
#include <limits>
#include <numeric>
#include <string>

namespace {
    const uint32_t MVHD_MATRIX_OFFSET = 9;
    const uint32_t MVHD_PREDEFINED_OFFSET = 6;
    const uint32_t TKHD_MATRIX_OFFSET = 9;
    const uint32_t VMHD_OPCOLOR_OFFSET = 3;
    const uint32_t HVC1_RESERVED_OFFSET = 6;
    const uint32_t HVC1_PREDEFINE_OFFSET = 16;
    const uint32_t HVC1_SKIP_OFFSET = 50;
    const uint32_t RESERVERED_INDEX_ZERO = 0;
    const uint32_t RESERVERED_INDEX_ONE = 1;
    const uint32_t MAX_DREF_ENTRYCOUNT = 1024;
    const uint32_t MAX_STSD_ENTRYCOUNT = 1024;
    const uint32_t MAX_STTS_ENTRYCOUNT = 1024 * 1024;
    const uint32_t MAX_STSZ_ENTRYCOUNT = 1024 * 1024;
    const uint32_t MAX_STSC_ENTRYCOUNT = 1024 * 1024;
    const uint32_t MAX_STCO_ENTRYCOUNT = 1024 * 1024;
    const uint32_t MAX_STSS_ENTRYCOUNT = 1024 * 1024;
    // Fixed on-disk size of one sample table entry, used to cross-check the declared entry count
    // against the bytes that are actually left in the box.
    const uint64_t STTS_ENTRY_SIZE = 8;
    const uint64_t STSC_ENTRY_SIZE = 12;
    const uint64_t STCO_ENTRY_SIZE = 4;
    const uint64_t STSZ_ENTRY_SIZE = 4;
    const uint64_t STSS_ENTRY_SIZE = 4;
    static constexpr uint32_t RESERVED1_SIZE = 6;
    static constexpr uint32_t RESERVED2_SIZE = 2;
    static constexpr uint32_t RESERVED3_SIZE = 4;
    static constexpr uint32_t PRE_DEFINED1_SIZE = 2;
    static constexpr uint32_t PRE_DEFINED2_SIZE = 12;
    static constexpr uint32_t PRE_DEFINED3_SIZE = 2;
    static constexpr uint32_t COMPRESSOR_NAME_SIZE = 31;

}

namespace OHOS {
namespace ImagePlugin {
static void SkipBytes(HeifStreamReader &reader, uint32_t skipSize)
{
    for (uint32_t i = 0; i < skipSize; i++) {
        reader.Read8();
    }
}

static std::string ReadFixedString(HeifStreamReader &reader, size_t length)
{
    bool cond = (length == 0);
    CHECK_ERROR_RETURN_RET(cond, "");

    cond = (!reader.CheckSize(length));
    CHECK_ERROR_RETURN_RET(cond, "");

    std::string result;
    result.resize(length);
    auto stream = reader.GetStream();
    CHECK_ERROR_RETURN_RET(!stream, std::string());
    bool res = stream->Read(&result[0], length);
    if (!res) {
        reader.SetError(true);
        return "";
    }
    return result;
}

static bool isStrictlyIncreasing(const std::vector<uint32_t>& vec)
{
    return std::is_sorted(vec.begin(), vec.end(), [](uint32_t a, uint32_t b) {
        return a < b;
    });
}

// ISO/IEC 14496-12 strings are null terminated. A box that omits the terminator is truncated, so
// bytes are consumed one by one and the end of the box simply ends the string.
static void ReadCString(HeifStreamReader &reader, std::string &out)
{
    while (reader.GetRemainSize() > 0) {
        uint8_t ch = reader.Read8();
        if (ch == 0) {
            return;
        }
        out.push_back(static_cast<char>(ch));
    }
}

heif_error HeifMoovBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    return ParseContentChildrenByReadChildren(reader, recursionCount);
}

heif_error HeifMvhdBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    if (GetVersion() == HEIF_BOX_VERSION_ONE) {
        creationTime_ = reader.Read64();
        modificationTime_ = reader.Read64();
        timescale_ = reader.Read32();
        duration_ = reader.Read32();
    } else {
        creationTime_ = reader.Read32();
        modificationTime_ = reader.Read32();
        timescale_ = reader.Read32();
        duration_ = reader.Read32();
    }
    rate_ = reader.Read32();
    volume_ = reader.Read16();
    reserved_ = reader.Read16();
    reserved2_[RESERVERED_INDEX_ZERO] = reader.Read32();
    reserved2_[RESERVERED_INDEX_ONE] = reader.Read32();
    for (uint32_t i = 0; i < MVHD_MATRIX_OFFSET; i++) {
        matrix_[i] = reader.Read32();
    }
    for (uint32_t i = 0; i < MVHD_PREDEFINED_OFFSET; i++) {
        preDefined_[i] = reader.Read32();
    }
    nextTrackId_ = reader.Read32();
    return reader.GetError();
}

heif_error HeifMvhdBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    if (GetVersion() == HEIF_BOX_VERSION_ONE) {
        writer.Write64(creationTime_);
        writer.Write64(modificationTime_);
        writer.Write32(timescale_);
        writer.Write64(duration_);
    } else {
        writer.Write32(creationTime_);
        writer.Write32(modificationTime_);
        writer.Write32(timescale_);
        writer.Write32(duration_);
    }
    writer.Write32(rate_);
    writer.Write16(volume_);
    writer.Write16(reserved_);
    writer.Write32(reserved2_[RESERVERED_INDEX_ZERO]);
    writer.Write32(reserved2_[RESERVERED_INDEX_ONE]);
    for (uint32_t i = 0; i < MVHD_MATRIX_OFFSET; i++) {
        writer.Write32(matrix_[i]);
    }
    for (uint32_t i = 0; i < MVHD_PREDEFINED_OFFSET; i++) {
        writer.Write32(preDefined_[i]);
    }
    writer.Write32(nextTrackId_);
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifTrakBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    return ParseContentChildrenByReadChildren(reader, recursionCount);
}

heif_error HeifTkhdBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    if (GetVersion() == HEIF_BOX_VERSION_ONE) {
        creationTime_ = reader.Read64();
        modificationTime_ = reader.Read64();
        trackId_ = reader.Read32();
        reserved1_ = reader.Read32();
        duration_ = reader.Read64();
    } else {
        creationTime_ = reader.Read32();
        modificationTime_ = reader.Read32();
        trackId_ = reader.Read32();
        reserved1_ = reader.Read32();
        duration_ = reader.Read32();
    }
    reserved2_[RESERVERED_INDEX_ZERO] = reader.Read32();
    reserved2_[RESERVERED_INDEX_ONE] = reader.Read32();
    layer_ = reader.Read16();
    alternateGroup_ = reader.Read16();
    volume_ = reader.Read16();
    reserved3_ = reader.Read16();
    for (uint32_t i = 0; i < TKHD_MATRIX_OFFSET; i++) {
        matrix_[i] = reader.Read32();
    }
    width_ = reader.Read32();
    height_ = reader.Read32();
    return reader.GetError();
}

heif_error HeifTkhdBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    if (GetVersion() == HEIF_BOX_VERSION_ONE) {
        writer.Write64(creationTime_);
        writer.Write64(modificationTime_);
        writer.Write32(trackId_);
        writer.Write32(reserved1_);
        writer.Write64(duration_);
    } else {
        writer.Write32(creationTime_);
        writer.Write32(modificationTime_);
        writer.Write32(trackId_);
        writer.Write32(reserved1_);
        writer.Write32(duration_);
    }
    writer.Write32(reserved2_[RESERVERED_INDEX_ZERO]);
    writer.Write32(reserved2_[RESERVERED_INDEX_ONE]);
    writer.Write16(layer_);
    writer.Write16(alternateGroup_);
    writer.Write16(volume_);
    writer.Write16(reserved3_);
    for (uint32_t i = 0; i < TKHD_MATRIX_OFFSET; i++) {
        writer.Write32(matrix_[i]);
    }
    writer.Write32(width_);
    writer.Write32(height_);

    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifMdiaBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    return ParseContentChildrenByReadChildren(reader, recursionCount);
}

heif_error HeifMdhdBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    if (GetVersion() == HEIF_BOX_VERSION_ONE) {
        creationTime_ = reader.Read64();
        modificationTime_ = reader.Read64();
        timescale_ = reader.Read32();
        duration_ = reader.Read64();
    } else {
        creationTime_ = reader.Read32();
        modificationTime_ = reader.Read32();
        timescale_ = reader.Read32();
        duration_ = reader.Read32();
    }
    language_ = reader.Read16();
    preDefined_ = reader.Read16();
    return reader.GetError();
}

heif_error HeifMdhdBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    if (GetVersion() == HEIF_BOX_VERSION_ONE) {
        writer.Write64(creationTime_);
        writer.Write64(modificationTime_);
        writer.Write32(timescale_);
        writer.Write64(duration_);
    } else {
        writer.Write32(creationTime_);
        writer.Write32(modificationTime_);
        writer.Write32(timescale_);
        writer.Write32(duration_);
    }
    writer.Write16(language_);
    writer.Write16(preDefined_);
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifMinfBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    return ParseContentChildrenByReadChildren(reader, recursionCount);
}

heif_error HeifVmhdBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    graphicsMode_ = reader.Read16();
    for (uint32_t i = 0; i < VMHD_OPCOLOR_OFFSET; i++) {
        opColor_[i] = reader.Read16();
    }
    return reader.GetError();
}

heif_error HeifVmhdBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write16(graphicsMode_);
    for (uint32_t  i = 0; i < VMHD_OPCOLOR_OFFSET; i++) {
        writer.Write16(opColor_[i]);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifDinfBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    return ParseContentChildrenByReadChildren(reader, recursionCount);
}

heif_error HeifDrefBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    entryCount_ = reader.Read32();
    if (entryCount_ > MAX_DREF_ENTRYCOUNT) {
        return heif_error_invalid_dref;
    }
    for (uint32_t i = 0; i < entryCount_; i++) {
        uint32_t recursionCount = recursionDepth_ + 1;
        CHECK_ERROR_RETURN_RET(recursionCount > MAX_RECURSION_COUNT, heif_error_too_many_recursion);
        std::shared_ptr<HeifBox> entry;
        heif_error error = HeifBox::MakeFromReader(reader, &entry, recursionCount);
        CHECK_ERROR_RETURN_RET(error != heif_error_ok, error);
        CHECK_ERROR_RETURN_RET(!entry, heif_error_invalid_dref);
        entries_.push_back(entry);
    }
    return reader.GetError();
}

heif_error HeifDrefBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(entryCount_);
    for (const auto& entry : entries_) {
        CHECK_ERROR_RETURN_RET(!entry, heif_error_invalid_dref);
        entry->Write(writer);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifDataEntryUrlBox::ParseContent(HeifStreamReader &reader)
{
    // A dref entry shorter than a full box is non-conformant. Keep the box so that the dref entry
    // count stays consistent instead of rejecting the whole file.
    if (reader.GetRemainSize() < UINT32_BYTES_NUM) {
        IMAGE_LOGW("Truncated url box, remain size: %{public}zu", reader.GetRemainSize());
        return heif_error_ok;
    }
    ParseFullHeader(reader);
    // A self-contained entry carries no location, and a truncated entry may miss it as well.
    if (!IsSelfContained()) {
        ReadCString(reader, location_);
    }
    return reader.GetError();
}

heif_error HeifDataEntryUrlBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    if (!IsSelfContained()) {
        writer.Write(location_);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifEdtsBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    return ParseContentChildrenByReadChildren(reader, recursionCount);
}

void HeifElstBox::InferFullBoxVersion()
{
    const uint64_t maxUint32 = std::numeric_limits<uint32_t>::max();
    const int64_t minInt32 = std::numeric_limits<int32_t>::min();
    const int64_t maxInt32 = std::numeric_limits<int32_t>::max();
    bool needVersionOne = false;
    for (const EditEntry &entry : entries_) {
        if (entry.segmentDuration > maxUint32 || entry.mediaTime < minInt32 || entry.mediaTime > maxInt32) {
            needVersionOne = true;
            break;
        }
    }
    // version 1 is kept as parsed so an untouched edit list round-trips byte for byte.
    const bool isVersionOne = GetVersion() == HEIF_BOX_VERSION_ONE || needVersionOne;
    SetVersion(static_cast<uint8_t>(isVersionOne ? HEIF_BOX_VERSION_ONE : HEIF_BOX_VERSION_ZERO));
}

heif_error HeifElstBox::ParseContent(HeifStreamReader &reader)
{
    // Keep a malformed edit list instead of rejecting the whole file: the edit list only shifts the
    // presentation of the samples and is not required to decode them.
    if (reader.GetRemainSize() < UINT32_BYTES_NUM) {
        IMAGE_LOGW("Truncated elst box, remain size: %{public}zu", reader.GetRemainSize());
        return heif_error_ok;
    }
    ParseFullHeader(reader);
    if (reader.GetRemainSize() < UINT32_BYTES_NUM) {
        IMAGE_LOGW("Truncated elst box, the entry count is missing");
        return heif_error_ok;
    }
    const bool isVersionOne = GetVersion() == HEIF_BOX_VERSION_ONE;
    const size_t entrySize = isVersionOne ?
        (UINT64_BYTES_NUM * 2 + UINT16_BYTES_NUM * 2) : (UINT32_BYTES_NUM * 2 + UINT16_BYTES_NUM * 2);

    uint32_t entryCount = reader.Read32();
    if (entryCount > MAX_ELST_ENTRY_COUNT) {
        IMAGE_LOGW("elst entry count exceeds the structural parse limit");
        entryCount = MAX_ELST_ENTRY_COUNT;
    }
    // A truncated edit list is non-conformant: keep the complete entries and normalize the entry
    // count on write instead of failing the whole file.
    for (uint32_t i = 0; i < entryCount && reader.GetRemainSize() >= entrySize; i++) {
        EditEntry entry;
        if (isVersionOne) {
            entry.segmentDuration = reader.Read64();
            entry.mediaTime = static_cast<int64_t>(reader.Read64());
        } else {
            entry.segmentDuration = reader.Read32();
            entry.mediaTime = static_cast<int64_t>(static_cast<int32_t>(reader.Read32()));
        }
        entry.mediaRateInteger = static_cast<int16_t>(reader.Read16());
        entry.mediaRateFraction = static_cast<int16_t>(reader.Read16());
        entries_.push_back(entry);
    }
    return reader.GetError();
}

heif_error HeifElstBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(static_cast<uint32_t>(entries_.size()));
    const bool isVersionOne = GetVersion() == HEIF_BOX_VERSION_ONE;
    for (const EditEntry &entry : entries_) {
        if (isVersionOne) {
            writer.Write64(entry.segmentDuration);
            writer.Write64(static_cast<uint64_t>(entry.mediaTime));
        } else {
            writer.Write32(static_cast<uint32_t>(entry.segmentDuration));
            writer.Write32(static_cast<uint32_t>(entry.mediaTime));
        }
        writer.Write16(static_cast<uint16_t>(entry.mediaRateInteger));
        writer.Write16(static_cast<uint16_t>(entry.mediaRateFraction));
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifTrackReferenceTypeBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    for (uint32_t trackId : trackIds_) {
        writer.Write32(trackId);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

std::vector<uint32_t> HeifTrefBox::GetReferenceTypes() const
{
    std::vector<uint32_t> referenceTypes;
    for (const auto &reference : children_) {
        if (reference != nullptr) {
            referenceTypes.push_back(reference->GetBoxType());
        }
    }
    return referenceTypes;
}

std::vector<uint32_t> HeifTrefBox::GetTrackIds(uint32_t referenceType) const
{
    for (const auto &reference : children_) {
        if (reference == nullptr || reference->GetBoxType() != referenceType) {
            continue;
        }
        auto typedReference = std::dynamic_pointer_cast<HeifTrackReferenceTypeBox>(reference);
        if (typedReference != nullptr) {
            return typedReference->GetTrackIds();
        }
    }
    return {};
}

heif_error HeifTrefBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    recursionCount++;
    CHECK_ERROR_RETURN_RET(recursionCount > MAX_RECURSION_COUNT, heif_error_too_many_recursion);
    while (!reader.IsAtEnd() && !reader.HasError()) {
        CHECK_ERROR_RETURN_RET(children_.size() >= MAX_REFERENCE_COUNT, heif_error_too_many_boxes);

        // The child box type is the reference type, so the header is read here instead of going
        // through HeifBox::MakeBox.
        HeifBox headerBox;
        heif_error error = headerBox.ParseHeader(reader);
        if (error != heif_error_ok) {
            // Track references are ancillary metadata, so a malformed one stops the parse of this
            // box instead of rejecting the whole file.
            IMAGE_LOGW("Truncated track reference box, remain size: %{public}zu", reader.GetRemainSize());
            return heif_error_ok;
        }
        if (headerBox.GetBoxSize() < headerBox.GetHeaderSize() || !reader.CheckSize(
            headerBox.GetBoxSize() - headerBox.GetHeaderSize())) {
            IMAGE_LOGW("Track reference box is larger than its parent box");
            return heif_error_ok;
        }

        uint64_t contentSize = headerBox.GetBoxSize() - headerBox.GetHeaderSize();
        auto reference = std::make_shared<HeifTrackReferenceTypeBox>(headerBox.GetBoxType());
        reference->SetHeaderInfo(headerBox);
        uint64_t trackIdCount = contentSize / UINT32_BYTES_NUM;
        CHECK_ERROR_RETURN_RET(trackIdCount > MAX_TRACK_ID_COUNT, heif_error_too_many_boxes);
        for (uint64_t i = 0; i < trackIdCount; i++) {
            reference->AddTrackId(reader.Read32());
        }
        // Consume a trailing partial track id so that the next sibling starts at the box boundary.
        for (uint64_t i = trackIdCount * UINT32_BYTES_NUM; i < contentSize; i++) {
            reader.Read8();
        }
        if (reader.HasError()) {
            return reader.GetError();
        }
        children_.push_back(reference);
    }
    return reader.GetError();
}

heif_error HeifStblBox::ParseContentChildren(HeifStreamReader &reader, uint32_t &recursionCount)
{
    return ParseContentChildrenByReadChildren(reader, recursionCount);
}

heif_error HeifStsdBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    entryCount_ = reader.Read32();
    if (entryCount_ > MAX_STSD_ENTRYCOUNT) {
        return heif_error_invalid_stsd;
    }
    for (uint32_t i = 0; i < entryCount_; i++) {
        uint32_t recursionCount = recursionDepth_ + 1;
        CHECK_ERROR_RETURN_RET(recursionCount > MAX_RECURSION_COUNT, heif_error_too_many_recursion);
        std::shared_ptr<HeifBox> entry;
        heif_error error = HeifBox::MakeFromReader(reader, &entry, recursionCount);
        CHECK_ERROR_RETURN_RET(error != heif_error_ok, error);
        CHECK_ERROR_RETURN_RET(!entry, heif_error_invalid_stsd);
        entries_.push_back(entry);
    }
    return reader.GetError();
}

heif_error HeifStsdBox::GetSampleEntryWidthHeight(uint32_t index, uint32_t &width, uint32_t &height)
{
    if (index >= entries_.size()) {
        return heif_error_invalid_index;
    }
    const auto entry = entries_[index];
    CHECK_ERROR_RETURN_RET(!entry, heif_error_invalid_stsd);

    if (entry->GetBoxType() == BOX_TYPE_HVC1) {
        auto hvc1Entry = std::dynamic_pointer_cast<HeifHvc1Box>(entry);
        CHECK_ERROR_RETURN_RET(!hvc1Entry, heif_error_invalid_stsd);
        width = hvc1Entry->GetWidth();
        height = hvc1Entry->GetHeight();
        return heif_error_ok;
    } else if (entry->GetBoxType() == BOX_TYPE_AV01) {
        auto av01Entry = std::dynamic_pointer_cast<HeifAv01Box>(entry);
        CHECK_ERROR_RETURN_RET(!av01Entry, heif_error_invalid_stsd);
        width = av01Entry->GetWidth();
        height = av01Entry->GetHeight();
        return heif_error_ok;
    }

    return heif_error_property_not_found;
}

std::shared_ptr<HeifBox> HeifStsdBox::GetHvccBox(uint32_t index)
{
    if (index >= entries_.size()) {
        return nullptr;
    }
    if (entries_[index] && entries_[index]->GetBoxType() == BOX_TYPE_HVC1) {
        auto hvc1Entry = std::dynamic_pointer_cast<HeifHvc1Box>(entries_[index]);
        return hvc1Entry->GetHvccBox();
    }
    return nullptr;
}

std::shared_ptr<HeifBox> HeifStsdBox::GetAv1cBox()
{
    for (const auto &entry : entries_) {
        if (entry && entry->GetBoxType() == BOX_TYPE_AV01) {
            auto av01Entry = std::dynamic_pointer_cast<HeifAv01Box>(entry);
            if (av01Entry) {
                return av01Entry->GetAv1cBox();
            }
        }
    }
    return nullptr;
}

heif_error HeifStsdBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(entryCount_);
    for (const auto& entry : entries_) {
        CHECK_ERROR_RETURN_RET(!entry, heif_error_invalid_stsd);
        entry->Write(writer);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifSttsBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    entryCount_ = reader.Read32();
    if (entryCount_ > MAX_STTS_ENTRYCOUNT) {
        return heif_error_invalid_stts;
    }
    // The declared entry count must be covered by the bytes left in the box, otherwise a truncated
    // box would spin the whole loop and allocate the full table before the error is noticed.
    CHECK_ERROR_RETURN_RET(static_cast<uint64_t>(entryCount_) * STTS_ENTRY_SIZE > reader.GetRemainSize(),
        heif_error_invalid_stts);
    for (uint32_t i = 0; i < entryCount_ && !reader.HasError() && !reader.IsAtEnd(); i++) {
        TimeToSampleEntry entry;
        entry.sampleCount = reader.Read32();
        entry.sampleDelta = reader.Read32();
        entries_.push_back(entry);
    }
    return reader.GetError();
}

heif_error HeifSttsBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(entryCount_);
    for (const auto& entry : entries_) {
        writer.Write32(entry.sampleCount);
        writer.Write32(entry.sampleDelta);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifSttsBox::GetSampleDelta(uint32_t index, uint32_t &value) const
{
    CHECK_ERROR_RETURN_RET(entries_.empty(), heif_error_invalid_stts);
    // sampleCount comes from the file and may sum up beyond uint32_t, accumulate in 64 bit so the
    // index comparison cannot be fooled by a wrap-around.
    uint64_t preCount = 0;
    for (const auto &entry : entries_) {
        preCount += entry.sampleCount;
        if (static_cast<uint64_t>(index) < preCount) {
            value = entry.sampleDelta;
            return heif_error_ok;
        }
    }
    return heif_error_invalid_stts;
}

heif_error HeifStscBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    entryCount_ = reader.Read32();
    if (entryCount_ > MAX_STSC_ENTRYCOUNT) {
        return heif_error_invalid_stsc;
    }
    CHECK_ERROR_RETURN_RET(static_cast<uint64_t>(entryCount_) * STSC_ENTRY_SIZE > reader.GetRemainSize(),
        heif_error_invalid_stsc);
    for (uint32_t i = 0; i < entryCount_ && !reader.HasError() && !reader.IsAtEnd(); i++) {
        SampleToChunkEntry entry;
        entry.firstChunk = reader.Read32();
        entry.samplesPerChunk = reader.Read32();
        entry.sampleDescriptionIndex = reader.Read32();
        entries_.push_back(entry);
    }
    return reader.GetError();
}

heif_error HeifStscBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(entryCount_);
    for (const auto& entry : entries_) {
        writer.Write32(entry.firstChunk);
        writer.Write32(entry.samplesPerChunk);
        writer.Write32(entry.sampleDescriptionIndex);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifStcoBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    entryCount_ = reader.Read32();
    if (entryCount_ > MAX_STCO_ENTRYCOUNT) {
        return heif_error_invalid_stco;
    }
    CHECK_ERROR_RETURN_RET(static_cast<uint64_t>(entryCount_) * STCO_ENTRY_SIZE > reader.GetRemainSize(),
        heif_error_invalid_stco);
    for (uint32_t i = 0; i < entryCount_ && !reader.HasError() && !reader.IsAtEnd(); i++) {
        chunkOffsets_.push_back(reader.Read32());
    }
    return reader.GetError();
}

heif_error HeifStcoBox::GetChunkOffset(uint32_t chunkIndex, uint32_t &chunkOffset)
{
    if (chunkIndex >= chunkOffsets_.size()) {
        return heif_error_invalid_index;
    }
    chunkOffset = chunkOffsets_[chunkIndex];
    return heif_error_ok;
}

heif_error HeifStcoBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(entryCount_);
    for (uint32_t offset : chunkOffsets_) {
        writer.Write32(offset);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifStszBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    sampleSize_ = reader.Read32();
    sampleCount_ = reader.Read32();
    CHECK_ERROR_RETURN_RET(sampleCount_ > MAX_STSZ_ENTRYCOUNT, heif_error_invalid_stsz);
    if (sampleSize_ == 0) {
        CHECK_ERROR_RETURN_RET(static_cast<uint64_t>(sampleCount_) * STSZ_ENTRY_SIZE > reader.GetRemainSize(),
            heif_error_invalid_stsz);
        for (uint32_t i = 0; i < sampleCount_ && !reader.HasError() && !reader.IsAtEnd(); i++) {
            entrySizes_.push_back(reader.Read32());
        }
    }
    return reader.GetError();
}

uint32_t HeifStszBox::GetSampleCount()
{
    return sampleCount_;
}

heif_error HeifStszBox::GetSampleSize(uint32_t sampleIndex, uint32_t &sampleSize)
{
    if (sampleIndex >= sampleCount_) {
        return heif_error_invalid_index;
    }
    // A non-zero sample_size means every sample has the same length and the file carries no table.
    if (sampleSize_ != 0) {
        sampleSize = sampleSize_;
        return heif_error_ok;
    }
    if (sampleIndex >= entrySizes_.size()) {
        return heif_error_invalid_index;
    }
    sampleSize = entrySizes_[sampleIndex];
    return heif_error_ok;
}

heif_error HeifStszBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(sampleSize_);
    writer.Write32(sampleCount_);
    if (sampleSize_ == 0) {
        for (uint32_t size : entrySizes_) {
            writer.Write32(size);
        }
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifStssBox::GetSampleNumbers(std::vector<uint32_t> &sampleNumbers)
{
    if (sampleNumbers_.empty()) {
        return heif_error_invalid_stss;
    }
    if (!isStrictlyIncreasing(sampleNumbers_)) {
        sampleNumbers_.clear();
        sampleNumbers_.shrink_to_fit();
        return heif_error_invalid_stss;
    }
    sampleNumbers = sampleNumbers_;
    return heif_error_ok;
}

heif_error HeifStssBox::Write(HeifStreamWriter &writer) const
{
    size_t boxStart = ReserveHeader(writer);
    writer.Write32(entryCount_);
    for (uint32_t number : sampleNumbers_) {
        writer.Write32(number);
    }
    WriteCalculatedHeader(writer, boxStart);
    return heif_error_ok;
}

heif_error HeifStssBox::ParseContent(HeifStreamReader &reader)
{
    ParseFullHeader(reader);
    entryCount_ = reader.Read32();
    if (entryCount_ > MAX_STSS_ENTRYCOUNT) {
        return heif_error_invalid_stss;
    }
    CHECK_ERROR_RETURN_RET(static_cast<uint64_t>(entryCount_) * STSS_ENTRY_SIZE > reader.GetRemainSize(),
        heif_error_invalid_stss);
    for (uint32_t i = 0; i < entryCount_ && !reader.HasError() && !reader.IsAtEnd(); i++) {
        sampleNumbers_.push_back(reader.Read32());
    }
    return reader.GetError();
}

heif_error HeifHvc1Box::ParseContent(HeifStreamReader &reader)
{
    for (uint32_t i = 0; i < HVC1_RESERVED_OFFSET; i++) {
        reserved_[i] = reader.Read8();
    }
    dataRefIndex_ = reader.Read16();
    for (uint32_t i = 0; i < HVC1_PREDEFINE_OFFSET; i++) {
        reader.Read8();
    }
    width_ = reader.Read16();
    height_ = reader.Read16();
    for (uint32_t i = 0; i < HVC1_SKIP_OFFSET; i++) {
        reader.Read8();
    }
    uint32_t recursionCount = recursionDepth_ + 1;
    CHECK_ERROR_RETURN_RET(recursionCount > MAX_RECURSION_COUNT, heif_error_too_many_recursion);
    heif_error error = HeifBox::MakeFromReader(reader, &hvccBox_, recursionCount);
    CHECK_ERROR_RETURN_RET(error != heif_error_ok, error);
    return reader.GetError();
}

heif_error HeifAv01Box::ParseContent(HeifStreamReader &reader)
{
    SkipBytes(reader, RESERVED1_SIZE);
    dataRefIndex_ = reader.Read16();
    SkipBytes(reader, PRE_DEFINED1_SIZE);
    SkipBytes(reader, RESERVED2_SIZE);
    SkipBytes(reader, PRE_DEFINED2_SIZE);
    width_ = reader.Read16();
    height_ = reader.Read16();
    horizResolution_ = reader.Read32();
    vertResolution_ = reader.Read32();
    SkipBytes(reader, RESERVED3_SIZE);
    frameCount_ = reader.Read16();

    size_t nameLength = reader.Read8();
    CHECK_ERROR_RETURN_RET(nameLength > COMPRESSOR_NAME_SIZE, heif_error_property_not_found);
    compressorName_ = ReadFixedString(reader, nameLength);
    SkipBytes(reader, COMPRESSOR_NAME_SIZE - nameLength);

    depth_ = reader.Read16();
    SkipBytes(reader, PRE_DEFINED3_SIZE);

    uint32_t recursionCount = recursionDepth_ + 1;
    CHECK_ERROR_RETURN_RET(recursionCount > MAX_RECURSION_COUNT, heif_error_too_many_recursion);
    heif_error error = HeifBox::MakeFromReader(reader, &av1cBox_, recursionCount);
    CHECK_ERROR_RETURN_RET(error != heif_error_ok, error);
    return reader.GetError();
}

} // namespace ImagePlugin
} // namespace OHOS
