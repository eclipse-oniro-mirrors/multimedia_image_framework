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

#define private public
#define protected public
#include <gtest/gtest.h>
#include "basic_box.h"
#include "heif_box.h"
#include "item_data_box.h"
#include "item_info_box.h"
#include "item_property_basic_box.h"
#include "item_property_box.h"
#include "item_property_color_box.h"
#include "item_property_display_box.h"
#include "item_property_hvcc_box.h"
#include "item_property_aux_box.h"
#include "item_property_transform_box.h"
#include "item_movie_box.h"
#include "item_ref_box.h"

#define TEST_FROM_ITEM_ID 1
#define TEST_TO_ITEM_ID_1 100
#define TEST_TO_ITEM_ID_2 200
#define TEST_TO_ITEM_ID_3 300
#define TEST_ITEM_COUNT 3

using namespace testing::ext;
namespace OHOS {
namespace ImagePlugin {
static constexpr size_t ERR_LENGTH = -1;
static constexpr size_t NORMAL_LENGTH = 1;
static constexpr size_t SIZE_32BITS = 0xFFFFFFFF;
static constexpr size_t UUID_TYPE_BYTE_NUM = 16;
static constexpr uint8_t LARGE_PROPERTY_INDEX_FLAG = 1;
static constexpr uint8_t PROPERTY_NUMBER = 2;
static constexpr uint8_t NOT_DEFAULT_INDEX = 1;
static constexpr uint8_t BOX_TYPE = 2;
std::vector<uint8_t> BUFFER = {0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
                               0x12, 0x34, 0x56, 0x78, 0x01, 0xAB, 0xCD};
static constexpr uint32_t NAL_LAYER_ID = 33;
static constexpr uint8_t SKIP_DOUBLE_DATA_PROCESS_BYTE = 2;
std::vector<uint8_t> HVCC_PARSE_CONTENT_TRUNCATED = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x02, 0x55 };
std::vector<uint8_t> VALID_STREAM_DATA = { 0x00, 0x01, 0x00, 0x00 };
std::vector<uint8_t> INVALID_STREAM_DATA = { 0x00, 0x01, 0x00, 0x02 };
std::vector<uint8_t> AUX_STREAM_DATA = { 0x00, 0x00, 0x00, 0x12, 'a', 'u', 'x', 'c', 0x00, 0x00, 0x00, 0x00,
    't', 'e', 's', 't', 0x00, 0x11, 0x22 };
std::vector<uint8_t> NAL_DATA = { 0x80, 0x04, 0x40 };
std::vector<uint8_t> NAL_UNITS = { 0x04, 0x40 };
std::vector<uint8_t> PARSE_SPS_NAL_DATA = { 0x80, 0xc0 };
std::vector<uint8_t> PARSE_SPS_NAL_UNITS = { 0xFF, 0x00, 0x01, 0x00, 0x01, 0x80 };
static constexpr uint8_t BIT_DEPTH_DIFF = 8;
static constexpr uint8_t READ_BIT_NUM_FLAG = 1;
static constexpr uint8_t NAL_UNIT_TYPE = 1;
static constexpr uint8_t NAL_INDEX = 1;
static constexpr uint8_t NAL_SIZE = 64;
static constexpr uint8_t VECTOR_SIZE = 10;
static constexpr uint8_t UNITS_SIZE = 8;
static constexpr uint32_t OPERATION_FAILED = -1;
static constexpr uint32_t ST_RPS_IDX = 1;
static constexpr uint32_t NUM_SHORT_TERM_REF_PIC_SETS = 1;
static constexpr uint32_t SIZE_ID = 2;
static constexpr uint32_t MAX_NUM_SUB_LAYER_MINUS = 1;
static constexpr uint64_t BOX_SIZE_OFFSET_SMALL = 1;
static constexpr uint64_t BOX_SIZE_OFFSET_BIG = 10;

static std::vector<uint8_t> SetUint32ToUint8Vertor(uint32_t data)
{
    std::vector<uint8_t> res = {
        static_cast<uint8_t>((data >> 24) & 0xFF),
        static_cast<uint8_t>((data >> 16) & 0xFF),
        static_cast<uint8_t>((data >> 8) & 0xFF),
        static_cast<uint8_t>(data & 0xFF)
    };
    return res;
}

static void ProcessBoxData(std::vector<uint8_t> &nalu)
{
    uint32_t naluSize = nalu.size();
    std::vector<uint32_t> indicesToDelete;
    for (uint32_t i = UINT16_BYTES_NUM; i < naluSize; ++i) {
        if (nalu[i - UINT8_BYTES_NUM] == 0x00 &&
            nalu[i - SKIP_DOUBLE_DATA_PROCESS_BYTE] == 0x00 && nalu[i] == 0x03) {
            indicesToDelete.push_back(i);
        }
    }
    for (auto it = indicesToDelete.rbegin(); it != indicesToDelete.rend(); ++it) {
        nalu.erase(nalu.begin() + *it);
    }
}

class HeifParserBoxTest : public testing::Test {
public:
    HeifParserBoxTest() {}
    ~HeifParserBoxTest() {}
};

/**
 * @tc.name: MovieBoxesRejectSuppressedInvalidChild
 * @tc.desc: A malformed CLLI child is suppressed by MakeFromReader and must not enter the entry list.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MovieBoxesRejectSuppressedInvalidChild, TestSize.Level3)
{
    const uint8_t data[] = {0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 8, 'c', 'l', 'l', 'i'};
    auto stream = std::make_shared<HeifBufferInputStream>(data, sizeof(data), true);
    HeifStreamReader drefReader(stream, 0, sizeof(data));
    HeifDrefBox dref;
    EXPECT_EQ(dref.ParseContent(drefReader), heif_error_invalid_dref);
    EXPECT_TRUE(dref.entries_.empty());
    auto secondStream = std::make_shared<HeifBufferInputStream>(data, sizeof(data), true);
    HeifStreamReader stsdReader(secondStream, 0, sizeof(data));
    HeifStsdBox stsd;
    EXPECT_EQ(stsd.ParseContent(stsdReader), heif_error_invalid_stsd);
    EXPECT_TRUE(stsd.entries_.empty());
}

/**
 * @tc.name: MovieBoxesRejectNullEntriesWhenWriting
 * @tc.desc: Cover the added guard and its valid counterpart.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MovieBoxesRejectNullEntriesWhenWriting, TestSize.Level3)
{
    HeifStreamWriter drefWriter;
    HeifDrefBox dref;
    dref.entries_.push_back(nullptr);
    EXPECT_EQ(dref.Write(drefWriter), heif_error_invalid_dref);
    HeifStreamWriter stsdWriter;
    HeifStsdBox stsd;
    stsd.entries_.push_back(nullptr);
    EXPECT_EQ(stsd.Write(stsdWriter), heif_error_invalid_stsd);
}

/**
 * @tc.name: ParseNalUnitArrayTest001
 * @tc.desc: Test HeifHvccBox.ParseNalUnitArray with one NAL entry where payload size matches available data.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseNalUnitArrayTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseNalUnitArrayTest001 start";
    HeifHvccBox heifHvccBox;
    auto stream = std::make_shared<HeifBufferInputStream>(VALID_STREAM_DATA.data(), VALID_STREAM_DATA.size(), true);
    HeifStreamReader reader(stream, 0, VALID_STREAM_DATA.size());
    std::vector<std::vector<uint8_t>> nalUnits;

    heif_error ret = heifHvccBox.ParseNalUnitArray(reader, nalUnits);
    ASSERT_EQ(ret, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseNalUnitArrayTest001 end";
}

/**
 * @tc.name: ParseNalUnitArrayTest002
 * @tc.desc: Test HeifHvccBox.ParseNalUnitArray when declared NAL size exceeds remaining bytes, expecting EOF.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseNalUnitArrayTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseNalUnitArrayTest002 start";
    HeifHvccBox heifHvccBox;
    auto stream = std::make_shared<HeifBufferInputStream>(INVALID_STREAM_DATA.data(), INVALID_STREAM_DATA.size(), true);
    HeifStreamReader reader(stream, 0, INVALID_STREAM_DATA.size());
    std::vector<std::vector<uint8_t>> nalUnits;

    heif_error ret = heifHvccBox.ParseNalUnitArray(reader, nalUnits);
    ASSERT_EQ(ret, heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseNalUnitArrayTest002 end";
}

/**
 * @tc.name: ParseContentTest006
 * @tc.desc: Test HeifHvccBox.ParseContent with truncated HVCC payload so that parsing of a NAL unit fails, returns EOF.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest006, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest006 start";
    HeifHvccBox heifHvccBox;
    auto stream = std::make_shared<HeifBufferInputStream>(HVCC_PARSE_CONTENT_TRUNCATED.data(),
        HVCC_PARSE_CONTENT_TRUNCATED.size(), true);
    HeifStreamReader reader(stream, 0, HVCC_PARSE_CONTENT_TRUNCATED.size());

    heif_error ret = heifHvccBox.ParseContent(reader);
    ASSERT_EQ(ret, heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest006 end";
}

/**
 * @tc.name: GetNaluTypeIdTest001
 * @tc.desc: Test HeifHvccBox.GetNaluTypeId with empty NAL buffer, expecting invalid type (-1).
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetNaluTypeIdTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetNaluTypeIdTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits;

    uint32_t ret = heifHvccBox.GetNaluTypeId(nalUnits);
    ASSERT_EQ(ret, OPERATION_FAILED);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetNaluTypeIdTest001 end";
}

/**
 * @tc.name: GetNaluTypeIdTest002
 * @tc.desc: Test HeifHvccBox.GetNaluTypeId with a single-byte NAL buffer, expecting type value 0.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetNaluTypeIdTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetNaluTypeIdTest002 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits;
    nalUnits.push_back(0x00);

    uint32_t ret = heifHvccBox.GetNaluTypeId(nalUnits);
    ASSERT_EQ(ret, 0);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetNaluTypeIdTest002 end";
}

/**
 * @tc.name: GetNaluDataTest001
 * @tc.desc: Test HeifHvccBox.GetNaluData when SPS NAL is absent from list, expecting empty data vector.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetNaluDataTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetNaluDataTest001 start";
    HeifHvccBox heifHvccBox;
    HvccNalArray nalArray;
    nalArray.nalUnitType = NAL_UNIT_TYPE;
    std::vector<HvccNalArray> nalArrays;
    nalArrays.push_back(nalArray);

    auto ret = heifHvccBox.GetNaluData(nalArrays, 0);
    ASSERT_EQ(ret, std::vector<uint8_t>());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetNaluDataTest001 end";
}

/**
 * @tc.name: ParserHvccColorRangeFlagTest001
 * @tc.desc: Test HeifHvccBox.ParserHvccColorRangeFlag returning false when SPS NAL cannot be found in arrays.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParserHvccColorRangeFlagTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParserHvccColorRangeFlagTest001 start";
    HeifHvccBox heifHvccBox;
    HvccNalArray nalArray;
    nalArray.nalUnitType = 0;
    std::vector<HvccNalArray> nalArrays;
    nalArrays.push_back(nalArray);

    bool ret = heifHvccBox.ParserHvccColorRangeFlag(nalArrays);
    ASSERT_EQ(ret, false);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParserHvccColorRangeFlagTest001 end";
}

/**
 * @tc.name: ProfileTierLevelTest001
 * @tc.desc: Test HeifHvccBox.ProfileTierLevel to ensure bit cursor advances when profilePresentFlag is enabled.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ProfileTierLevelTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ProfileTierLevelTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits(VECTOR_SIZE, 0xFF);
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(nalUnits.size() * BIT_DEPTH_DIFF);

    heifHvccBox.ProfileTierLevel(nalUnits, 0, MAX_NUM_SUB_LAYER_MINUS);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ProfileTierLevelTest001 end";
}

/**
 * @tc.name: ParseSpsSyntaxTest001
 * @tc.desc: Test HeifHvccBox.ParseSpsSyntax to verify SPS conformanceWindowFlag is parsed and set correctly.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseSpsSyntaxTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsSyntaxTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits(NAL_SIZE, 0xFF);
    nalUnits[0] = 0x00;
    nalUnits[NAL_INDEX] = 0x00;
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(nalUnits.size() * BIT_DEPTH_DIFF);

    heifHvccBox.ParseSpsSyntax(nalUnits);
    ASSERT_EQ(heifHvccBox.spsConfig_.conformanceWindowFlag, READ_BIT_NUM_FLAG);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsSyntaxTest001 end";
}

/**
 * @tc.name: ReadGolombCodesForSizeIdTest001
 * @tc.desc: Test HeifHvccBox.ReadGolombCodesForSizeId with sizeId > 1 to cover extra leading Golomb read.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ReadGolombCodesForSizeIdTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadGolombCodesForSizeIdTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits(UNITS_SIZE, 0xFF);
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(nalUnits.size() * BIT_DEPTH_DIFF);

    heifHvccBox.ReadGolombCodesForSizeId(nalUnits, SIZE_ID);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadGolombCodesForSizeIdTest001 end";
}

/**
 * @tc.name: ReadGolombCodesForSizeIdTest002
 * @tc.desc: Test HeifHvccBox.ReadGolombCodesForSizeId with minimal sizeId to exercise only coefficient decoding path.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ReadGolombCodesForSizeIdTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadGolombCodesForSizeIdTest002 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits(UNITS_SIZE, 0xFF);
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(nalUnits.size() * BIT_DEPTH_DIFF);

    heifHvccBox.ReadGolombCodesForSizeId(nalUnits, READ_BIT_NUM_FLAG);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadGolombCodesForSizeIdTest002 end";
}

/**
 * @tc.name: ParseSpsScallListDataTest001
 * @tc.desc: Test HeifHvccBox.ParseSpsScallListData where scaling list flags trigger both direct coefficient and
 *           default paths.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseSpsScallListDataTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsScallListDataTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits(UNITS_SIZE, 0xFF);
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(nalUnits.size() * BIT_DEPTH_DIFF);

    heifHvccBox.ParseSpsScallListData(nalUnits);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsScallListDataTest001 end";
}

/**
 * @tc.name: ParseSpsScallListDataTest002
 * @tc.desc: Test HeifHvccBox.ParseSpsScallListData with empty NAL buffer to ensure function exits safely.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseSpsScallListDataTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsScallListDataTest002 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits;

    heifHvccBox.ParseSpsScallListData(nalUnits);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsScallListDataTest002 end";
}

/**
 * @tc.name: ParseSpsVuiParameterTest001
 * @tc.desc: Test HeifHvccBox.ParseSpsVuiParameter to cover aspect ratio, overscan and video signal presence flags.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseSpsVuiParameterTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsVuiParameterTest001 start";
    HeifHvccBox heifHvccBox;
    bool ret = heifHvccBox.ParseSpsVuiParameter(PARSE_SPS_NAL_UNITS);
    ASSERT_EQ(ret, true);

    HeifHvccBox heifHvccBoxNal;
    ret = heifHvccBoxNal.ParseSpsVuiParameter(PARSE_SPS_NAL_DATA);
    ASSERT_EQ(ret, true);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsVuiParameterTest001 end";
}

/**
 * @tc.name: ParseStRefPicSetTest001
 * @tc.desc: Test HeifHvccBox.ParseStRefPicSet when stRpsIdx equals numShortTermRefPicSets to drive
 *           prediction-delta branch.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseStRefPicSetTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseStRefPicSetTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits(NAL_SIZE, 0xFF);
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(nalUnits.size() * BIT_DEPTH_DIFF);

    heifHvccBox.ParseStRefPicSet(nalUnits, ST_RPS_IDX, NUM_SHORT_TERM_REF_PIC_SETS);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseStRefPicSetTest001 end";
}

/**
 * @tc.name: ParseStRefPicSetTest002
 * @tc.desc: Test HeifHvccBox.ParseStRefPicSet in non-prediction mode and with repeated parsing to cover both branches.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseStRefPicSetTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseStRefPicSetTest002 start";
    HeifHvccBox heifHvccBox;
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(NAL_UNITS.size() * BIT_DEPTH_DIFF);

    heifHvccBox.ParseStRefPicSet(NAL_UNITS, 0, NUM_SHORT_TERM_REF_PIC_SETS);
    ASSERT_GT(heifHvccBox.pos_, 0u);

    heifHvccBox.pos_ = 0;
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(NAL_DATA.size() * BIT_DEPTH_DIFF);
    heifHvccBox.ParseStRefPicSet(NAL_DATA, 0, NUM_SHORT_TERM_REF_PIC_SETS);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseStRefPicSetTest002 end";
}

/**
 * @tc.name: ParseSpsSyntaxScalingListTest001
 * @tc.desc: Test HeifHvccBox.ParseSpsSyntaxScalingList to ensure scaling list enable flags and PCM fields are consumed.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseSpsSyntaxScalingListTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsSyntaxScalingListTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalUnits(NAL_SIZE, 0xFF);

    heifHvccBox.ParseSpsSyntaxScalingList(nalUnits);
    ASSERT_GT(heifHvccBox.pos_, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseSpsSyntaxScalingListTest001 end";
}

/**
 * @tc.name: ParseContentTest007
 * @tc.desc: Test HeifColrBox.ParseContent returns EOF when declared profile section is larger than remaining bytes.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest007, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest007 start";
    HeifColrBox heifColrBox;
    heifColrBox.headerSize_ = UINT64_BYTES_NUM;
    heifColrBox.boxSize_ = heifColrBox.headerSize_ + UINT32_BYTES_NUM + BOX_SIZE_OFFSET_BIG;

    auto streamData = SetUint32ToUint8Vertor(COLOR_TYPE_PROF);
    auto stream = std::make_shared<HeifBufferInputStream>(streamData.data(), streamData.size(), true);
    HeifStreamReader reader(stream, 0, streamData.size());

    heif_error ret = heifColrBox.ParseContent(reader);
    ASSERT_EQ(ret, heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest007 end";
}

/**
 * @tc.name: ParseContentTest008
 * @tc.desc: Test HeifColrBox.ParseContent returns EOF when BOX_TYPE_NCLX data is truncated so CheckSize fails.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest008, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest008 start";
    HeifColrBox heifColrBox;
    heifColrBox.headerSize_ = UINT64_BYTES_NUM;
    heifColrBox.boxSize_ = heifColrBox.headerSize_ + UINT32_BYTES_NUM + BOX_SIZE_OFFSET_SMALL;

    auto streamData = SetUint32ToUint8Vertor(BOX_TYPE_NCLX);
    auto stream = std::make_shared<HeifBufferInputStream>(streamData.data(), streamData.size(), true);
    HeifStreamReader reader(stream, 0, streamData.size());

    heif_error ret = heifColrBox.ParseContent(reader);
    ASSERT_EQ(ret, heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest008 end";
}

/**
 * @tc.name: ParseContentTest009
 * @tc.desc: Test HeifAuxcBox.ParseContent so incoming stream contains aux subtypes and they are appended.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest009, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest009 start";
    HeifAuxcBox heifAuxcBox;
    auto stream = std::make_shared<HeifBufferInputStream>(AUX_STREAM_DATA.data(), AUX_STREAM_DATA.size(), true);
    HeifStreamReader reader(stream, 0, AUX_STREAM_DATA.size());

    heif_error ret = heifAuxcBox.ParseContent(reader);
    ASSERT_EQ(ret, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest009 end";
}

/**
 * @tc.name: ParseContentTest001
 * @tc.desc: HeifImirBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest001 start";
    HeifImirBox heifImirBox;
    auto stream = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    HeifStreamReader reader(stream, 0, 0);
    heif_error ret = heifImirBox.ParseContent(reader);
    ASSERT_NE(ret, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest001 end";
}

/**
 * @tc.name: WriteTest001
 * @tc.desc: HeifImirBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest001 start";
    HeifImirBox heifImirBox;
    heifImirBox.direction_ = HeifTransformMirrorDirection::INVALID;
    HeifStreamWriter write;
    heif_error ret = heifImirBox.Write(write);
    ASSERT_EQ(ret, heif_invalid_mirror_direction);
    heifImirBox.direction_ = HeifTransformMirrorDirection::HORIZONTAL;
    ret = heifImirBox.Write(write);
    ASSERT_EQ(ret, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest001 end";
}

/**
 * @tc.name: WriteTest002
 * @tc.desc: HeifNclxColorProfile
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest002 start";
    HeifNclxColorProfile heifNclx(0, 0, 0, 0);
    HeifStreamWriter write;
    heif_error ret = heifNclx.Write(write);
    ASSERT_EQ(ret, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest002 end";
}

/**
 * @tc.name: GetPropertyTest001
 * @tc.desc: HeifIpcoBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetPropertyTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertyTest001 start";
    auto heifIpcoBox = std::make_shared<HeifIpcoBox>();
    std::shared_ptr<HeifIpmaBox> heifIpmaBox = std::make_shared<HeifIpmaBox>();
    heif_item_id itemId = 1;
    uint32_t boxType = 0;
    struct PropertyAssociation rec {
        .essential = false,
        .propertyIndex = 0,
    };
    std::vector<PropertyAssociation> proPerty;
    proPerty.push_back(rec);
    struct PropertyEntry ref {
        .itemId = 0,
        .associations = proPerty,
    };
    heifIpmaBox->entries_.push_back(ref);
    EXPECT_EQ(heifIpcoBox->GetProperty(itemId, heifIpmaBox, boxType), nullptr);
    itemId = 0;
    EXPECT_EQ(heifIpcoBox->GetProperty(itemId, heifIpmaBox, boxType), nullptr);
    heifIpmaBox->entries_.clear();
    rec.propertyIndex = 1;
    proPerty.push_back(rec);
    ref.associations = proPerty;
    heifIpmaBox->entries_.push_back(ref);
    std::shared_ptr<HeifBox> heifBox = std::make_shared<HeifBox>(0);
    heifIpcoBox->children_.push_back(heifBox);
    heifIpcoBox->GetProperty(itemId, heifIpmaBox, boxType);
    boxType = 1;
    EXPECT_EQ(heifIpcoBox->GetProperty(itemId, heifIpmaBox, boxType), nullptr);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertyTest001 end";
}

/**
 * @tc.name: GetPropertiesTest001
 * @tc.desc: HeifIpcoBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetPropertiesTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertiesTest001 start";
    auto heifIpcoBox = std::make_shared<HeifIpcoBox>();
    uint32_t itemId = 1;
    std::shared_ptr<HeifIpmaBox> ipma = std::make_shared<HeifIpmaBox>();
    std::vector<std::shared_ptr<HeifBox>> outProperties;
    struct PropertyAssociation rec {
        .essential = false,
        .propertyIndex = 16,
    };
    std::vector<PropertyAssociation> proPerty;
    proPerty.push_back(rec);
    struct PropertyEntry ref {
        .itemId = 0,
        .associations = proPerty,
    };
    ipma->entries_.push_back(ref);
    EXPECT_EQ(heifIpcoBox->GetProperties(itemId, ipma, outProperties), heif_error_property_not_found);
    itemId = 0;
    EXPECT_EQ(heifIpcoBox->GetProperties(itemId, ipma, outProperties), heif_error_invalid_property_index);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertiesTest001 end";
}

/**
 * @tc.name: GetPropertiesTest002
 * @tc.desc: HeifIpmaBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetPropertiesTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertiesTest002 start";
    auto heifIpmaBox = std::make_shared<HeifIpmaBox>();
    uint32_t itemId = 1;
    struct PropertyEntry ref {.itemId = 0};
    heifIpmaBox->entries_.push_back(ref);
    EXPECT_EQ(heifIpmaBox->GetProperties(itemId), nullptr);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertiesTest002 end";
}

/**
 * @tc.name: InferFullBoxVersionTest001
 * @tc.desc: HeifIpmaBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, InferFullBoxVersionTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferFullBoxVersionTest001 start";
    auto heifIpmaBox = std::make_shared<HeifIpmaBox>();
    struct PropertyEntry ref {.itemId = 0xFFFFFFFF};
    heifIpmaBox->entries_.push_back(ref);
    heifIpmaBox->InferFullBoxVersion();
    EXPECT_EQ(heifIpmaBox->version_, HEIF_BOX_VERSION_ONE);
    heifIpmaBox->entries_.clear();
    struct PropertyAssociation rec {
        .essential = false,
        .propertyIndex = 0x8F,
    };
    std::vector<PropertyAssociation> proPerty;
    proPerty.push_back(rec);
    ref.itemId = 0xFF00;
    ref.associations = proPerty;
    heifIpmaBox->entries_.push_back(ref);
    heifIpmaBox->InferFullBoxVersion();
    EXPECT_EQ(heifIpmaBox->version_, HEIF_BOX_VERSION_ZERO);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferFullBoxVersionTest001 end";
}

/**
 * @tc.name: ParseItemRefTest001
 * @tc.desc: HeifIrefBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseItemRefTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseItemRefTest001 start";
    auto heifIrefBox = std::make_shared<HeifIrefBox>();
    auto inputStream = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    HeifStreamReader reader(inputStream, 0, 0);
    HeifIrefBox::Reference ref;
    heifIrefBox->version_ = 1;
    heifIrefBox->ParseItemRef(reader, ref);
    ASSERT_EQ(ref.toItemIds.size(), 0);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseItemRefTest001 end";
}

/**
 * @tc.name: ParseContentTooManyReferencesTest001
 * @tc.desc: An iref box carrying more references than the total limit must be rejected instead of
 *           being expanded into memory (each 14 byte child box becomes a Reference with heap data).
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTooManyReferencesTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTooManyReferencesTest001 start";
    // Keep in sync with MAX_TOTAL_REFS in item_ref_box.cpp.
    constexpr uint32_t maxTotalRefs = 8192;
    constexpr uint32_t childBoxSize = 14;  // header + fromItemId + referenceCount + one item id
    constexpr uint32_t childCount = maxTotalRefs + 1;
    // The box size covers the size field, the type field, the FullBox version/flags and all children.
    // Leaving out the version/flags truncates the last child, so parsing stops at eof before the cap.
    constexpr uint32_t irefHeaderSize = UINT32_BYTES_NUM + UINT32_BYTES_NUM + UINT32_BYTES_NUM;
    std::vector<uint8_t> data;
    auto appendU16 = [&data](uint16_t value) {
        data.push_back(static_cast<uint8_t>(value >> ONE_BYTE_SHIFT));
        data.push_back(static_cast<uint8_t>(value & 0xFF));
    };
    auto appendU32 = [&appendU16](uint32_t value) {
        appendU16(static_cast<uint16_t>(value >> TWO_BYTES_SHIFT));
        appendU16(static_cast<uint16_t>(value & 0xFFFF));
    };
    appendU32(irefHeaderSize + childCount * childBoxSize);
    const std::vector<uint8_t> irefType = {'i', 'r', 'e', 'f'};
    const std::vector<uint8_t> childType = {'d', 'i', 'm', 'g'};
    data.insert(data.end(), irefType.begin(), irefType.end());
    appendU32(0);  // version 0, flags 0
    for (uint32_t i = 0; i < childCount; i++) {
        appendU32(childBoxSize);
        data.insert(data.end(), childType.begin(), childType.end());
        appendU16(TEST_FROM_ITEM_ID);
        appendU16(1);  // one target item id
        appendU16(TEST_TO_ITEM_ID_1);
    }

    // Keep the buffer and the declared box size in sync: a mismatch makes the parser stop at eof.
    ASSERT_EQ(data.size(), static_cast<size_t>(irefHeaderSize + childCount * childBoxSize));

    auto inputStream = std::make_shared<HeifBufferInputStream>(data.data(), data.size(), true);
    HeifStreamReader reader(inputStream, 0, data.size());
    std::shared_ptr<HeifBox> box;
    uint32_t recursionCount = 0;
    heif_error err = HeifBox::MakeFromReader(reader, &box, recursionCount);
    EXPECT_EQ(err, heif_error_too_many_boxes);
    EXPECT_EQ(box, nullptr);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTooManyReferencesTest001 end";
}

/**
 * @tc.name: InferFullBoxVersionTest002
 * @tc.desc: HeifIrefBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, InferFullBoxVersionTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferFullBoxVersionTest002 start";
    auto heifIrefBox = std::make_shared<HeifIrefBox>();
    struct HeifIrefBox::Reference ref {.fromItemId = 0xFFFFFFFF};
    heifIrefBox->references_.push_back(ref);
    EXPECT_TRUE((0xFFFFFFFF >> TWO_BYTES_SHIFT) > 0);
    heifIrefBox->InferFullBoxVersion();
    heifIrefBox->references_.clear();
    ref.fromItemId = 0x00000000;
    ref.toItemIds.push_back(0xFFFFFFFF);
    heifIrefBox->references_.push_back(ref);
    EXPECT_TRUE((0x00000000 >> TWO_BYTES_SHIFT) == 0);
    heifIrefBox->InferFullBoxVersion();
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferFullBoxVersionTest002 end";
}

/**
 * @tc.name: HasReferencesTest001
 * @tc.desc: HeifIrefBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, HasReferencesTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: HasReferencesTest001 start";
    auto heifIrefBox = std::make_shared<HeifIrefBox>();
    heif_item_id itemId = 0;
    struct HeifIrefBox::Reference ref {.fromItemId = 0};
    heifIrefBox->references_.push_back(ref);
    EXPECT_EQ(heifIrefBox->HasReferences(itemId), true);
    heifIrefBox->references_.clear();
    ref.fromItemId = 1;
    heifIrefBox->references_.push_back(ref);
    EXPECT_EQ(heifIrefBox->HasReferences(itemId), false);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: HasReferencesTest001 end";
}

/**
 * @tc.name: ParseContentTest002
 * @tc.desc: HeifIinfBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest002 start";
    HeifIinfBox heifIinfBox;
    HeifInfeBox heifInfeBox;
    auto stream = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    HeifStreamReader reader(stream, 0, 0);
    reader.hasError_ = false;
    ASSERT_EQ(heifIinfBox.ParseContent(reader), heif_error_ok);
    heifInfeBox.version_ = 0;
    heifInfeBox.ParseContent(reader);
    heifInfeBox.version_ = 3;
    heifInfeBox.ParseContent(reader);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest002 end";
}

/**
 * @tc.name: InferFullBoxVersionTest003
 * @tc.desc: HeifInfeBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, InferFullBoxVersionTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferFullBoxVersionTest003 start";
    HeifInfeBox heifInfeBox;
    heifInfeBox.isHidden_ = false;
    heifInfeBox.itemType_ = "";
    ASSERT_EQ(heifInfeBox.itemType_.empty(), true);
    heifInfeBox.itemId_ = 0xFFFFFFFF;
    heifInfeBox.InferFullBoxVersion();
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferFullBoxVersionTest003 end";
}

/**
 * @tc.name: WriteTest003
 * @tc.desc: HeifInfeBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest003 start";
    HeifInfeBox heifInfeBox;
    HeifStreamWriter write;
    heifInfeBox.version_ = 0;
    ASSERT_EQ(heifInfeBox.Write(write), heif_error_ok);
    heifInfeBox.version_ = HEIF_BOX_VERSION_THREE;
    heifInfeBox.itemType_ = "";
    ASSERT_EQ(heifInfeBox.itemType_.empty(), true);
    ASSERT_EQ(heifInfeBox.Write(write), heif_error_ok);
    heifInfeBox.itemType_ = "uri";
    ASSERT_EQ(heifInfeBox.Write(write), heif_error_ok);
    HeifPtimBox heifPtimBox;
    heifPtimBox.version_ = HEIF_BOX_VERSION_ONE;
    ASSERT_EQ(heifPtimBox.Write(write), heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest003 end";
}

/**
 * @tc.name: InferHeaderSizeTest001
 * @tc.desc: HeifBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, InferHeaderSizeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferHeaderSizeTest001 start";
    HeifBox heifBox;
    heifBox. boxType_ = BOX_TYPE_UUID;
    ASSERT_EQ(heifBox.InferHeaderSize(), 24);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: InferHeaderSizeTest001 end";
}

/**
 * @tc.name: AppendNalDataTest001
 * @tc.desc: HeifHvccBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, AppendNalDataTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendNalDataTest001 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalData = {0x01, 0x02, 0x03, 0x04};
    heifHvccBox.AppendNalData(nalData);
    ASSERT_EQ(heifHvccBox.nalArrays_.size(), 1);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendNalDataTest001 end";
}

/**
 * @tc.name: AppendNalDataTest001
 * @tc.desc: Decode HeifHvccBox to valid SPS
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, AppendNalDataTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendNalDataTest002 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalData = {0X42, 0X01, 0X01, 0X03, 0X70, 0X00, 0X00, 0X03, 0X00, 0X90, 0X00,
        0X00, 0X03, 0X00, 0X00, 0X03, 0X00, 0X5a, 0Xa0, 0X04, 0X02, 0X00, 0X80, 0X59, 0X6e, 0Xa4, 0X92,
        0X9a, 0Xe6, 0Xc0, 0X80, 0X00, 0X00, 0X03, 0X00, 0X80, 0X00, 0X00, 0X03, 0X00, 0X84, 0x22, 0X00,
        0X01, 0x00, 0x07};
    heifHvccBox.ProcessBoxData(nalData);
    heifHvccBox.ParseNalUnitAnalysisSps(nalData);
    auto spsConfig = heifHvccBox.GetSpsConfig();
    ASSERT_EQ(spsConfig.nalUnitType, NAL_LAYER_ID);
    ASSERT_EQ(spsConfig.bitDepthLumaMinus8, 0);
    ASSERT_EQ(spsConfig.bitDepthChromaMinus8, 0);
    ASSERT_EQ(spsConfig.chromaFormatIdc, 1);
    ASSERT_EQ(spsConfig.picWidthInLumaSamples, 512);
    ASSERT_EQ(spsConfig.picHeightInLumaSamples, 512);
    ASSERT_EQ(spsConfig.videoRangeFlag, 1);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendNalDataTest002 end";
}

/**
 * @tc.name: AppendNalDataTest003
 * @tc.desc: Decode HeifHvccBox to valid SPS
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, AppendNalDataTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendNalDataTest003 start";
    HeifHvccBox heifHvccBox;
    std::vector<uint8_t> nalData = {0x42, 0x01, 0x03, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
        0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x00, 0x00, 0xa0, 0x01, 0x80, 0x20, 0x15, 0x96, 0x37, 0xfd,
        0xc8, 0xb2, 0x6b, 0xb7, 0x35, 0x02, 0x02, 0x05, 0x00, 0x80, 0x22, 0x00, 0x01, 0x00, 0x07};
    ProcessBoxData(nalData);
    heifHvccBox.ParseNalUnitAnalysisSps(nalData);
    auto spsConfig = heifHvccBox.GetSpsConfig();
    ASSERT_EQ(spsConfig.nalUnitType, NAL_LAYER_ID);
    ASSERT_EQ(spsConfig.bitDepthLumaMinus8, 0);
    ASSERT_EQ(spsConfig.bitDepthChromaMinus8, 0);
    ASSERT_EQ(spsConfig.chromaFormatIdc, 1);
    ASSERT_EQ(spsConfig.picWidthInLumaSamples, 3072);
    ASSERT_EQ(spsConfig.picHeightInLumaSamples, 344);
    ASSERT_EQ(spsConfig.videoRangeFlag, 0);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendNalDataTest003 end";
}

/**
 * @tc.name: ParseExtentsTest001
 * @tc.desc: HeifIlocBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseExtentsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseExtentsTest001 start";
    HeifIlocBox heifIlocBox;
    HeifIlocBox::Item item;
    auto stream = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    HeifStreamReader reader(stream, 0, 0);
    heifIlocBox.version_ = HEIF_BOX_VERSION_ONE;
    heifIlocBox.ParseExtents(item, reader, 4, 4, 4);
    heifIlocBox.ParseExtents(item, reader, 8, 8, 8);
    ASSERT_EQ(item.extents.size(), 0);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseExtentsTest001 end";
}

/**
 * @tc.name: AppendDataTest001
 * @tc.desc: HeifIlocBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, AppendDataTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendDataTest001 start";
    HeifIlocBox heifIlocBox;
    heif_item_id itemId = 0;
    std::vector<uint8_t> data;
    uint8_t constructionMethod = 1;
    ASSERT_EQ(heifIlocBox.UpdateData(itemId, data, constructionMethod), heif_invalid_exif_data);
    ASSERT_EQ(heifIlocBox.items_.size(), 0);
    constructionMethod = 0;
    ASSERT_EQ(heifIlocBox.UpdateData(itemId, data, constructionMethod), heif_error_item_not_found);
    heifIlocBox.items_.resize(2);
    ASSERT_EQ(heifIlocBox.items_.size(), 2);
    ASSERT_EQ(heifIlocBox.UpdateData(itemId, data, constructionMethod), heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AppendDataTest001 end";
}

/**
 * @tc.name: ReadToExtentDataTest001
 * @tc.desc: HeifIlocBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ReadToExtentDataTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadToExtentDataTest001 start";
    HeifIlocBox heifIlocBox;
    HeifIlocBox::Item item;
    struct HeifIlocBox::Extent ref {.offset = 1};
    item.extents.push_back(ref);
    item.baseOffset = 1;
    std::shared_ptr<HeifBufferInputStream> stream = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    stream->length_ = 0;
    std::shared_ptr<HeifIdatBox> idatBox = std::make_shared<HeifIdatBox>();
    item.constructionMethod = 0;
    ASSERT_EQ(heifIlocBox.ReadToExtentData(item, stream, idatBox), heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadToExtentDataTest001 end";
}

/**
 * @tc.name: WriteTest004
 * @tc.desc: HeifIdatBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest004 start";
    HeifIdatBox heifIdatBox;
    HeifStreamWriter writer;
    heifIdatBox.dataForWriting_ = {0xff};
    ASSERT_EQ(heifIdatBox.dataForWriting_.empty(), false);
    ASSERT_EQ(heifIdatBox.Write(writer), heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest004 end";
}

/**
 * @tc.name: ReadDataTest001
 * @tc.desc: HeifIdatBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ReadDataTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadDataTest001 start";
    HeifIdatBox heifIdatBox;
    std::shared_ptr<HeifInputStream> stream;
    std::vector<uint8_t> outData;
    heifIdatBox.startPos_ = 1;
    ASSERT_EQ(heifIdatBox.ReadData(stream, 16, 0, outData), heif_error_eof);
    ASSERT_EQ(heifIdatBox.ReadData(stream, 0, 16, outData), heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadDataTest001 end";
}

/**
 * @tc.name: ParseHeaderTest001
 * @tc.desc: Test ParseHeader when boxType is BOX_TYPE_UUID and size is enough or not
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseHeaderTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseHeaderTest001 start";
    uint32_t boxSize = 1;
    auto data = SetUint32ToUint8Vertor(boxSize);
    auto type = SetUint32ToUint8Vertor(BOX_TYPE_UUID);
    data.insert(data.end(), type.begin(), type.end());
    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), UINT64_BYTES_NUM, true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader1(stream, 0, UINT64_BYTES_NUM);

    HeifBox heifBox;
    heif_error error = heifBox.ParseContent(reader1);
    EXPECT_EQ(error, heif_error_ok);

    HeifStreamReader reader2(stream, 0, UUID_TYPE_BYTE_NUM);
    error = heifBox.ParseContent(reader2);
    EXPECT_EQ(error, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseHeaderTest001 end";
}

/**
 * @tc.name: ParseContentTest003
 * @tc.desc: Test ParseContent of HeifPixiBox when CheckSize failed
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest003 start";
    HeifPixiBox heifPixBox;
    auto stream = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader(stream, 0, ERR_LENGTH);

    heif_error error = heifPixBox.ParseContent(reader);
    EXPECT_EQ(error, heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest003 end";
}

/**
 * @tc.name: WriteHeaderTest001
 * @tc.desc: Test WriteHeader when boxSize over 32 bits
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteHeaderTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteHeaderTest001 start";
    HeifBox heifBox;
    HeifStreamWriter writer;
    size_t boxSize = SIZE_32BITS + 1;

    heif_error error = heifBox.WriteHeader(writer, boxSize);
    EXPECT_EQ(error, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteHeaderTest001 end";
}

/**
 * @tc.name: WriteHeaderTest002
 * @tc.desc: Test WriteHeader when boxSize over 32 bits
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteHeaderTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteHeaderTest002 start";
    HeifBox heifBox;
    HeifStreamWriter writer;
    size_t boxSize = SIZE_32BITS + 1;
    heifBox.boxType_ = BOX_TYPE_UUID;

    heif_error error = heifBox.WriteHeader(writer, boxSize);
    EXPECT_EQ(error, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteHeaderTest002 end";
}

/**
 * @tc.name: ParseContentTest004
 * @tc.desc: Test ParseContent of HeifBox when CheckSize failed
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest004 start";
    auto stream = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader(stream, 0, ERR_LENGTH);
    HeifBox heifBox;

    heif_error error = heifBox.ParseContent(reader);
    EXPECT_EQ(error, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest004 end";
}

/**
 * @tc.name: ParseContentChildrenTest001
 * @tc.desc: Test ParseContentChildren when CheckSize succeed or failed
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentChildrenTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentChildrenTest001 start";
    auto stream1 = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    ASSERT_NE(stream1, nullptr);
    HeifStreamReader reader1(stream1, 0, NORMAL_LENGTH);
    HeifBox heifBox;
    uint32_t recursionCount = 0;

    heif_error error = heifBox.ParseContentChildren(reader1, recursionCount);
    EXPECT_EQ(error, heif_error_ok);

    recursionCount = 0;
    auto stream2 = std::make_shared<HeifBufferInputStream>(nullptr, 0, true);
    ASSERT_NE(stream2, nullptr);
    HeifStreamReader reader2(stream2, 0, ERR_LENGTH);
    error = heifBox.ParseContentChildren(reader2, recursionCount);
    EXPECT_EQ(error, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentChildrenTest001 end";
}


/**
 * @tc.name: MakeFromReaderTest001
 * @tc.desc: Test MakeFromReader when reader HasError is true or boxContentSize is error
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeFromReaderTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeFromReaderTest001 start";
    uint32_t recursionCount = 0;
    uint32_t boxSize = 1;
    auto data = SetUint32ToUint8Vertor(boxSize);
    auto type = SetUint32ToUint8Vertor(BOX_TYPE_FTYP);
    data.insert(data.end(), type.begin(), type.end());
    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), UINT64_BYTES_NUM, true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader(stream, 0, UINT64_BYTES_NUM);
    reader.hasError_ = true;
    std::shared_ptr<HeifBox> heifBoxSptr;

    HeifBox heifBox;
    heif_error error = heifBox.MakeFromReader(reader, &heifBoxSptr, recursionCount);
    EXPECT_EQ(error, heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeFromReaderTest001 end";
}

/**
 * @tc.name: GetPropertiesTest003
 * @tc.desc: Test HeifIpcoBox.GetProperties with propertyIndex equal to 0.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetPropertiesTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertiesTest003 start";
    auto heifIpcoBox = std::make_shared<HeifIpcoBox>();
    uint32_t itemId = 0;
    std::shared_ptr<HeifIpmaBox> ipma = std::make_shared<HeifIpmaBox>();
    std::vector<std::shared_ptr<HeifBox>> outProperties;

    struct PropertyAssociation rec {
        .essential = false,
        .propertyIndex = 0,
    };
    std::vector<PropertyAssociation> property;
    property.push_back(rec);
    struct PropertyEntry ref {
        .itemId = 0,
        .associations = property,
    };
    ipma->entries_.push_back(ref);

    ASSERT_EQ(heifIpcoBox->GetProperties(itemId, ipma, outProperties), heif_error_ok);
    ASSERT_EQ(outProperties.empty(), true);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertiesTest003 end";
}

/**
 * @tc.name: GetPropertyTest002
 * @tc.desc: Test HeifIpcoBox.GetProperty with matching property.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetPropertyTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertyTest002 start";
    auto heifIpcoBox = std::make_shared<HeifIpcoBox>();
    std::shared_ptr<HeifIpmaBox> heifIpmaBox = std::make_shared<HeifIpmaBox>();
    heif_item_id itemId = NOT_DEFAULT_INDEX;
    uint32_t boxType = NOT_DEFAULT_INDEX;

    auto property = std::make_shared<HeifBox>(boxType);
    heifIpcoBox->children_.push_back(property);

    struct PropertyAssociation assoc {
        .essential = false,
        .propertyIndex = NOT_DEFAULT_INDEX,
    };
    std::vector<PropertyAssociation> proPerty;
    proPerty.push_back(assoc);
    struct PropertyEntry entry {
        .itemId = itemId,
        .associations = proPerty,
    };
    heifIpmaBox->entries_.push_back(entry);

    auto result = heifIpcoBox->GetProperty(itemId, heifIpmaBox, boxType);
    ASSERT_NE(result, nullptr);
    ASSERT_EQ(result->GetBoxType(), boxType);

    boxType = BOX_TYPE;
    result = heifIpcoBox->GetProperty(itemId, heifIpmaBox, boxType);
    ASSERT_EQ(result, nullptr);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetPropertyTest002 end";
}

/**
 * @tc.name: ParseContentTest005
 * @tc.desc: Test HeifIpmaBox.ParseContent, parsing content of HeifIpmaBox successfully.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest005 start";
    HeifIpmaBox heifIpmaBox;
    auto stream = std::make_shared<HeifBufferInputStream>(BUFFER.data(), BUFFER.size(), true);
    HeifStreamReader reader(stream, 0, BUFFER.size());

    heif_error ret = heifIpmaBox.ParseContent(reader);
    ASSERT_EQ(ret, heif_error_ok);
    EXPECT_FALSE(reader.HasError());
    EXPECT_TRUE(reader.IsAtEnd());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentTest005 end";
}

/**
 * @tc.name: AddPropertyTest001
 * @tc.desc: Test HeifIpmaBox.AddProperty, adding an already existing property.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, AddPropertyTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AddPropertyTest001 start";
    std::shared_ptr<HeifIpmaBox> heifIpmaBox = std::make_shared<HeifIpmaBox>();
    heif_item_id itemId = NOT_DEFAULT_INDEX;

    struct PropertyAssociation assoc {
        .essential = false,
        .propertyIndex = NOT_DEFAULT_INDEX,
    };
    std::vector<PropertyAssociation> proPerty;
    proPerty.push_back(assoc);
    struct PropertyEntry entry {
        .itemId = itemId,
        .associations = proPerty,
    };
    heifIpmaBox->entries_.push_back(entry);

    heifIpmaBox->AddProperty(0, assoc);
    ASSERT_EQ(heifIpmaBox->entries_.size(), PROPERTY_NUMBER);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: AddPropertyTest001 end";
}

/**
 * @tc.name: WriteTest005
 * @tc.desc: Test HeifIpmaBox.Write, writing a HeifIpmaBox to a stream successfully.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest005 start";
    HeifIpmaBox heifIpmaBox;
    HeifStreamWriter writer;

    heifIpmaBox.SetVersion(HEIF_BOX_VERSION_ONE);
    heifIpmaBox.SetFlags(LARGE_PROPERTY_INDEX_FLAG);
    PropertyAssociation assoc;
    assoc.essential = true;
    assoc.propertyIndex = NOT_DEFAULT_INDEX;

    PropertyEntry entry;
    entry.itemId = NOT_DEFAULT_INDEX;
    entry.associations.push_back(assoc);
    heifIpmaBox.entries_.push_back(entry);

    heif_error ret = heifIpmaBox.Write(writer);
    ASSERT_EQ(ret, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteTest005 end";
}

/**
 * @tc.name: ParseHeaderTest002
 * @tc.desc: test ParseHeader interface to cover BOX_TYPE_UUID branch
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseHeaderTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseHeaderTest002 start";
    std::vector<uint8_t> data;
    uint32_t boxSize = 24;
    auto sizeData = SetUint32ToUint8Vertor(boxSize);
    data.insert(data.end(), sizeData.begin(), sizeData.end());
    auto typeData = SetUint32ToUint8Vertor(BOX_TYPE_UUID);
    data.insert(data.end(), typeData.begin(), typeData.end());
    std::vector<uint8_t> uuidData = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
    };
    data.insert(data.end(), uuidData.begin(), uuidData.end());
    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), data.size(), true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader(stream, 0, data.size());
    HeifBox heifBox;
    heif_error error = heifBox.ParseHeader(reader);
    EXPECT_EQ(error, heif_error_ok);
    EXPECT_EQ(heifBox.GetBoxType(), BOX_TYPE_UUID);
    EXPECT_EQ(heifBox.boxUuidType_.size(), UUID_TYPE_BYTE_NUM);
    EXPECT_EQ(memcmp(heifBox.boxUuidType_.data(), uuidData.data(), UUID_TYPE_BYTE_NUM), 0);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseHeaderTest002 end";
}

/**
 * @tc.name: ParseHeaderTest003
 * @tc.desc: test ParseHeader interface to cover BOX_TYPE_UUID branch with successful CheckSize
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseHeaderTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseHeaderTest003 start";
    std::vector<uint8_t> data;
    uint32_t boxSize = 24;
    auto sizeData = SetUint32ToUint8Vertor(boxSize);
    data.insert(data.end(), sizeData.begin(), sizeData.end());
    auto typeData = SetUint32ToUint8Vertor(BOX_TYPE_UUID);
    data.insert(data.end(), typeData.begin(), typeData.end());
    std::vector<uint8_t> uuidData = {
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
        0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90
    };
    data.insert(data.end(), uuidData.begin(), uuidData.end());
    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), data.size(), true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader(stream, 0, data.size());
    HeifBox heifBox;
    heif_error error = heifBox.ParseHeader(reader);
    EXPECT_EQ(error, heif_error_ok);
    EXPECT_EQ(heifBox.GetBoxType(), BOX_TYPE_UUID);
    EXPECT_EQ(heifBox.boxUuidType_.size(), UUID_TYPE_BYTE_NUM);
    EXPECT_EQ(memcmp(heifBox.boxUuidType_.data(), uuidData.data(), UUID_TYPE_BYTE_NUM), 0);
    EXPECT_EQ(heifBox.headerSize_, UINT64_BYTES_NUM + UUID_TYPE_BYTE_NUM);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseHeaderTest003 end";
}

/**
 * @tc.name: MakeBox001
 * @tc.desc: test MakeBox when boxType is imir
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeBox001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBox001 start";
    uint32_t boxType = fourcc_to_code("imir");
    std::shared_ptr<HeifBox> test = HeifBox::MakeBox(boxType);
    ASSERT_NE(test, nullptr);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBox001 end";
}

/**
 * @tc.name: MakeFromReaderTest002
 * @tc.desc: test MakeFromReader interface to cover invalid box size branch
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeFromReaderTest002, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeFromReaderTest002 start";
    uint32_t recursionCount = 0;
    uint32_t boxSize = 4;
    auto sizeData = SetUint32ToUint8Vertor(boxSize);
    auto typeData = SetUint32ToUint8Vertor(BOX_TYPE_FTYP);
    std::vector<uint8_t> data;
    data.insert(data.end(), sizeData.begin(), sizeData.end());
    data.insert(data.end(), typeData.begin(), typeData.end());
    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), data.size(), true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader(stream, 0, data.size());
    std::shared_ptr<HeifBox> heifBoxSptr;
    HeifBox heifBox;
    heif_error error = heifBox.MakeFromReader(reader, &heifBoxSptr, recursionCount);
    EXPECT_EQ(error, heif_error_invalid_box_size);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeFromReaderTest002 end";
}

/**
 * @tc.name: ReadChildren001
 * @tc.desc: test ReadChildren interface
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ReadChildren001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadChildren001 start";
    uint32_t recursionCount = 0;
    uint32_t boxSize = 1;
    auto data = SetUint32ToUint8Vertor(boxSize);
    auto type = SetUint32ToUint8Vertor(BOX_TYPE_FTYP);
    data.insert(data.end(), type.begin(), type.end());
    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), UINT64_BYTES_NUM, true);
    ASSERT_NE(stream, nullptr);
    HeifStreamReader reader(stream, 0, UINT64_BYTES_NUM);
    reader.hasError_ = true;

    HeifBox heifBox;
    heif_error error = heifBox.ReadChildren(reader, recursionCount);
    EXPECT_EQ(error, heif_error_eof);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ReadChildren001 end";
}

/**
 * @tc.name: WriteChildren001
 * @tc.desc: test WriteChildren interface
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, WriteChildren001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteChildren001 start";
    HeifBox parentBox;
    auto grplChild = std::make_shared<HeifBox>();
    grplChild->boxType_ = BOX_TYPE_GRPL;
    auto normalChild = std::make_shared<HeifBox>();
    normalChild->boxType_ = BOX_TYPE_FTYP;
    parentBox.children_.push_back(grplChild);
    parentBox.children_.push_back(normalChild);
    HeifStreamWriter writer;
    heif_error error = parentBox.WriteChildren(writer);
    EXPECT_EQ(error, heif_error_ok);
    const std::vector<uint8_t>& writtenData = writer.GetData();
    EXPECT_GE(writtenData.size(), 8u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: WriteChildren001 end";
}

/**
 * @tc.name: ParseItemRefNormalLoopTest001
 * @tc.desc: Test parsing complete item reference data with multiple target items
 *           Verifies correct extraction of all referenced item IDs from stream
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseItemRefNormalLoopTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseItemRefNormalLoopTest001 start";
    HeifIrefBox heifIrefBox;
    HeifIrefBox::Reference ref;

    std::vector<uint8_t> data;
    auto fromId = SetUint32ToUint8Vertor(TEST_FROM_ITEM_ID);
    data.insert(data.end(), fromId.begin(), fromId.end());
    data.push_back(0x00);
    data.push_back(TEST_ITEM_COUNT);
    auto toId1 = SetUint32ToUint8Vertor(TEST_TO_ITEM_ID_1);
    data.insert(data.end(), toId1.begin(), toId1.end());
    auto toId2 = SetUint32ToUint8Vertor(TEST_TO_ITEM_ID_2);
    data.insert(data.end(), toId2.begin(), toId2.end());
    auto toId3 = SetUint32ToUint8Vertor(TEST_TO_ITEM_ID_3);
    data.insert(data.end(), toId3.begin(), toId3.end());

    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), data.size(), true);
    HeifStreamReader reader(stream, 0, data.size());

    heifIrefBox.version_ = HEIF_BOX_VERSION_ONE;
    heifIrefBox.ParseItemRef(reader, ref);

    ASSERT_EQ(ref.fromItemId, TEST_FROM_ITEM_ID);
    ASSERT_EQ(ref.toItemIds.size(), TEST_ITEM_COUNT);
    ASSERT_EQ(ref.toItemIds[0], TEST_TO_ITEM_ID_1);
    ASSERT_EQ(ref.toItemIds[1], TEST_TO_ITEM_ID_2);
    ASSERT_EQ(ref.toItemIds[2], TEST_TO_ITEM_ID_3);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseItemRefNormalLoopTest001 end";
}

/**
 * @tc.name: ParseContentHeaderErrorTest001
 * @tc.desc: Test parsing IREF box with truncated child box data stream
 *           Ensures proper error detection when box structure is incomplete
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseContentHeaderErrorTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentHeaderErrorTest001 start";
    HeifIrefBox heifIrefBox;

    std::vector<uint8_t> data = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), data.size(), true);
    HeifStreamReader reader(stream, 0, data.size());

    heif_error error = heifIrefBox.ParseContent(reader);

    ASSERT_NE(error, heif_error_ok);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseContentHeaderErrorTest001 end";
}

static const uint16_t MDCV_RED_X = 35400;
static const uint16_t MDCV_RED_Y = 14600;
static const uint16_t MDCV_GREEN_X = 8500;
static const uint16_t MDCV_GREEN_Y = 39850;
static const uint16_t MDCV_BLUE_X = 6550;
static const uint16_t MDCV_BLUE_Y = 2300;
static const uint16_t MDCV_WHITE_X = 15635;
static const uint16_t MDCV_WHITE_Y = 16450;
static const uint32_t MDCV_LUMA_MAX = 1000;
static const uint32_t MDCV_LUMA_MIN = 50;
static const uint32_t MDCV_BOX_SIZE = 32;

static void AppendUint16(std::vector<uint8_t> &data, uint16_t value)
{
    data.push_back(static_cast<uint8_t>((value >> ONE_BYTE_SHIFT) & 0xFF));
    data.push_back(static_cast<uint8_t>(value & 0xFF));
}

static void AppendUint32(std::vector<uint8_t> &data, uint32_t value)
{
    data.push_back(static_cast<uint8_t>((value >> THREE_BYTES_SHIFT) & 0xFF));
    data.push_back(static_cast<uint8_t>((value >> TWO_BYTES_SHIFT) & 0xFF));
    data.push_back(static_cast<uint8_t>((value >> ONE_BYTE_SHIFT) & 0xFF));
    data.push_back(static_cast<uint8_t>(value & 0xFF));
}

static std::vector<uint8_t> MakeMdcvBoxData()
{
    std::vector<uint8_t> data;
    AppendUint32(data, MDCV_BOX_SIZE);
    AppendUint32(data, BOX_TYPE_MDCV);
    AppendUint16(data, MDCV_RED_X);
    AppendUint16(data, MDCV_RED_Y);
    AppendUint16(data, MDCV_GREEN_X);
    AppendUint16(data, MDCV_GREEN_Y);
    AppendUint16(data, MDCV_BLUE_X);
    AppendUint16(data, MDCV_BLUE_Y);
    AppendUint16(data, MDCV_WHITE_X);
    AppendUint16(data, MDCV_WHITE_Y);
    AppendUint32(data, MDCV_LUMA_MAX);
    AppendUint32(data, MDCV_LUMA_MIN);
    return data;
}

static std::shared_ptr<HeifBox> MakeBoxFromData(const std::vector<uint8_t> &data, heif_error &error)
{
    auto stream = std::make_shared<HeifBufferInputStream>(data.data(), data.size(), true);
    HeifStreamReader reader(stream, 0, data.size());
    std::shared_ptr<HeifBox> box;
    uint32_t recursionCount = 0;
    error = HeifBox::MakeFromReader(reader, &box, recursionCount);
    return box;
}

/**
 * @tc.name: MakeBoxMdcvTest001
 * @tc.desc: test MakeBox when boxType is mdcv, the box must not fall back to the generic HeifBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeBoxMdcvTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxMdcvTest001 start";
    std::shared_ptr<HeifBox> test = HeifBox::MakeBox(BOX_TYPE_MDCV);
    ASSERT_NE(test, nullptr);
    // A generic HeifBox keeps boxType_ == 0, so this also proves the factory mapping.
    ASSERT_EQ(test->GetBoxType(), BOX_TYPE_MDCV);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxMdcvTest001 end";
}

/**
 * @tc.name: ParseAndWriteMdcvBoxTest001
 * @tc.desc: parse a conformant mdcv box and verify Write reproduces the original bytes
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseAndWriteMdcvBoxTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteMdcvBoxTest001 start";
    std::vector<uint8_t> data = MakeMdcvBoxData();
    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);
    ASSERT_EQ(box->GetBoxType(), BOX_TYPE_MDCV);
    ASSERT_EQ(box->GetBoxSize(), data.size());

    // The round trip below only passes when MakeBox created HeifMdcvBox; the test target is
    // built with -fno-rtti, so downcast with static_pointer_cast after that check.
    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), data.size());
    ASSERT_EQ(writer.GetData(), data);

    auto mdcvBox = std::static_pointer_cast<HeifMdcvBox>(box);
    DisplayColourVolume volume = mdcvBox->GetColourVolume();
    ASSERT_EQ(volume.red.x, MDCV_RED_X);
    ASSERT_EQ(volume.red.y, MDCV_RED_Y);
    ASSERT_EQ(volume.green.x, MDCV_GREEN_X);
    ASSERT_EQ(volume.green.y, MDCV_GREEN_Y);
    ASSERT_EQ(volume.blue.x, MDCV_BLUE_X);
    ASSERT_EQ(volume.blue.y, MDCV_BLUE_Y);
    ASSERT_EQ(volume.whitePoint.x, MDCV_WHITE_X);
    ASSERT_EQ(volume.whitePoint.y, MDCV_WHITE_Y);
    ASSERT_EQ(volume.luminanceMax, MDCV_LUMA_MAX);
    ASSERT_EQ(volume.luminanceMin, MDCV_LUMA_MIN);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteMdcvBoxTest001 end";
}

/**
 * @tc.name: ParseTruncatedMdcvBoxTest001
 * @tc.desc: a truncated mdcv box must keep the parse alive and expose zero-valued fields
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseTruncatedMdcvBoxTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseTruncatedMdcvBoxTest001 start";
    std::vector<uint8_t> data = {0x00, 0x00, 0x00, 0x10, 'm', 'd', 'c', 'v',
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    // the truncated box is normalized to the fixed payload size when it is written back
    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), MDCV_BOX_SIZE);

    auto mdcvBox = std::static_pointer_cast<HeifMdcvBox>(box);
    ASSERT_EQ(mdcvBox->GetColourVolume().red.x, 0);
    ASSERT_EQ(mdcvBox->GetColourVolume().luminanceMax, 0);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseTruncatedMdcvBoxTest001 end";
}

/**
 * @tc.name: ParseMdcvPropertyFromIpcoTest001
 * @tc.desc: mdcv is parsed as a HeifMdcvBox property inside ipco instead of a generic HeifBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseMdcvPropertyFromIpcoTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseMdcvPropertyFromIpcoTest001 start";
    std::vector<uint8_t> mdcvData = MakeMdcvBoxData();
    std::vector<uint8_t> data;
    AppendUint32(data, static_cast<uint32_t>(UINT64_BYTES_NUM + mdcvData.size()));
    AppendUint32(data, BOX_TYPE_IPCO);
    data.insert(data.end(), mdcvData.begin(), mdcvData.end());

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetData(), data);

    const auto &children = box->GetChildren();
    ASSERT_EQ(children.size(), static_cast<size_t>(1));
    ASSERT_EQ(children[0]->GetBoxType(), BOX_TYPE_MDCV);
    ASSERT_EQ(children[0]->GetBoxSize(), mdcvData.size());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseMdcvPropertyFromIpcoTest001 end";
}

static const uint32_t HVCC_BOX_SIZE = 31;
static const uint64_t HVCC_CONSTRAINT_FLAGS_B0 = 0xB00000000000ULL;
static const uint64_t HVCC_CONSTRAINT_FLAGS_BFC8 = 0xBFC800000000ULL;

static std::vector<uint8_t> MakeHvccBoxData(uint64_t constraintFlags)
{
    std::vector<uint8_t> data;
    AppendUint32(data, HVCC_BOX_SIZE);
    AppendUint32(data, BOX_TYPE_HVCC);
    data.push_back(1);              // configurationVersion
    data.push_back(0x01);           // general_profile_space/tier_flag/profile_idc
    AppendUint32(data, 0x60000000); // general_profile_compatibility_flags
    AppendUint32(data, static_cast<uint32_t>((constraintFlags >> TWO_BYTES_SHIFT) & 0xFFFFFFFF));
    AppendUint16(data, static_cast<uint16_t>(constraintFlags & 0xFFFF));
    data.push_back(0x5A);           // general_level_idc
    AppendUint16(data, 0xF000);     // min_spatial_segmentation_idc
    data.push_back(0xFC);           // parallelismType
    data.push_back(0xFD);           // chromaFormat
    data.push_back(0xF8);           // bitDepthLumaMinus8
    data.push_back(0xF8);           // bitDepthChromaMinus8
    AppendUint16(data, 0);          // avgFrameRate
    data.push_back(0x0F);           // const_frame_rate/num_temporal_layers/lengthSizeMinusOne
    data.push_back(0);              // numOfArrays
    return data;
}

/**
 * @tc.name: HvccConstraintFlagsRoundTripTest001
 * @tc.desc: general_constraint_indicator_flags is 48 bits and must survive parse + write unchanged
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, HvccConstraintFlagsRoundTripTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: HvccConstraintFlagsRoundTripTest001 start";
    for (uint64_t flags : {HVCC_CONSTRAINT_FLAGS_B0, HVCC_CONSTRAINT_FLAGS_BFC8}) {
        std::vector<uint8_t> data = MakeHvccBoxData(flags);
        heif_error error = heif_error_ok;
        auto box = MakeBoxFromData(data, error);
        ASSERT_EQ(error, heif_error_ok);
        ASSERT_NE(box, nullptr);

        HeifStreamWriter writer;
        ASSERT_EQ(box->Write(writer), heif_error_ok);
        ASSERT_EQ(writer.GetDataSize(), data.size());
        ASSERT_EQ(writer.GetData(), data);

        auto hvccBox = std::static_pointer_cast<HeifHvccBox>(box);
        ASSERT_EQ(hvccBox->GetConfig().generalConstraintIndicatorFlags, flags);
    }
    GTEST_LOG_(INFO) << "HeifParserBoxTest: HvccConstraintFlagsRoundTripTest001 end";
}

static std::vector<uint8_t> MakeEntityGroupData(uint32_t groupType, uint32_t groupId,
    const std::vector<uint32_t> &entityIds)
{
    std::vector<uint8_t> data;
    size_t groupSize = UINT64_BYTES_NUM + UINT32_BYTES_NUM * 3 + UINT32_BYTES_NUM * entityIds.size();
    AppendUint32(data, static_cast<uint32_t>(groupSize));
    AppendUint32(data, groupType);
    AppendUint32(data, 0); // version/flags
    AppendUint32(data, groupId);
    AppendUint32(data, static_cast<uint32_t>(entityIds.size()));
    for (uint32_t entityId : entityIds) {
        AppendUint32(data, entityId);
    }
    return data;
}

static std::vector<uint8_t> MakeGrplBoxData(const std::vector<std::vector<uint8_t>> &groups)
{
    std::vector<uint8_t> content;
    for (const auto &group : groups) {
        content.insert(content.end(), group.begin(), group.end());
    }
    std::vector<uint8_t> data;
    AppendUint32(data, static_cast<uint32_t>(UINT64_BYTES_NUM + content.size()));
    AppendUint32(data, BOX_TYPE_GRPL);
    data.insert(data.end(), content.begin(), content.end());
    return data;
}

/**
 * @tc.name: MakeBoxGrplTest001
 * @tc.desc: test MakeBox when boxType is grpl, the box must not fall back to the generic HeifBox
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeBoxGrplTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxGrplTest001 start";
    std::shared_ptr<HeifBox> test = HeifBox::MakeBox(BOX_TYPE_GRPL);
    ASSERT_NE(test, nullptr);
    // A generic HeifBox keeps boxType_ == 0, so this also proves the factory mapping.
    ASSERT_EQ(test->GetBoxType(), BOX_TYPE_GRPL);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxGrplTest001 end";
}

/**
 * @tc.name: GrplBoxRoundTripTest001
 * @tc.desc: entity groups (altr and an unknown grouping type) must survive parse + write unchanged
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GrplBoxRoundTripTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplBoxRoundTripTest001 start";
    std::vector<uint8_t> altrGroup = MakeEntityGroupData(BOX_TYPE_ALTR, 29, {27, 21});
    std::vector<uint8_t> vendorGroup = MakeEntityGroupData(fourcc_to_code("zzzz"), 30, {1, 2, 3});
    std::vector<uint8_t> data = MakeGrplBoxData({altrGroup, vendorGroup});

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), data.size());
    ASSERT_EQ(writer.GetData(), data);

    auto grplBox = std::static_pointer_cast<HeifGrplBox>(box);
    ASSERT_EQ(grplBox->GetGroups().size(), static_cast<size_t>(2));
    ASSERT_EQ(grplBox->GetGroups()[0].groupType, BOX_TYPE_ALTR);
    ASSERT_EQ(grplBox->GetGroups()[0].groupId, 29);
    ASSERT_EQ(grplBox->GetGroups()[0].entityIds, std::vector<uint32_t>({27, 21}));
    ASSERT_EQ(grplBox->GetGroups()[1].groupType, fourcc_to_code("zzzz"));
    ASSERT_EQ(grplBox->GetGroups()[1].entityIds.size(), static_cast<size_t>(3));
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplBoxRoundTripTest001 end";
}

/**
 * @tc.name: GrplAltrQueryTest001
 * @tc.desc: altr is an entity group inside grpl; it must be queryable and preserved
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GrplAltrQueryTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplAltrQueryTest001 start";
    std::vector<uint8_t> data = MakeGrplBoxData({
        MakeEntityGroupData(BOX_TYPE_ALTR, 29, {27, 21}),
        MakeEntityGroupData(fourcc_to_code("ster"), 31, {3}),
    });

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetData(), data);

    auto grplBox = std::static_pointer_cast<HeifGrplBox>(box);
    ASSERT_TRUE(grplBox->HasGroup(BOX_TYPE_ALTR));
    ASSERT_TRUE(grplBox->HasGroup(fourcc_to_code("ster")));
    ASSERT_FALSE(grplBox->HasGroup(fourcc_to_code("zzzz")));
    ASSERT_EQ(grplBox->GetEntityIds(BOX_TYPE_ALTR), std::vector<uint32_t>({27, 21}));
    ASSERT_TRUE(grplBox->GetEntityIds(fourcc_to_code("zzzz")).empty());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplAltrQueryTest001 end";
}

/**
 * @tc.name: GrplGroupCountLimitTest001
 * @tc.desc: groups beyond the structural parse bound are kept verbatim and survive a rewrite
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GrplGroupCountLimitTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplGroupCountLimitTest001 start";
    std::vector<std::vector<uint8_t>> groups;
    for (uint32_t index = 0; index <= HeifGrplBox::MAX_GROUP_COUNT; ++index) {
        groups.push_back(MakeEntityGroupData(BOX_TYPE_ALTR, index, {index}));
    }
    std::vector<uint8_t> data = MakeGrplBoxData(groups);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetData(), data);

    auto grplBox = std::static_pointer_cast<HeifGrplBox>(box);
    ASSERT_EQ(grplBox->GetGroups().size(), static_cast<size_t>(HeifGrplBox::MAX_GROUP_COUNT));
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplGroupCountLimitTest001 end";
}

/**
 * @tc.name: GrplEmptyBoxTest001
 * @tc.desc: an empty grpl box is valid and must be written back as is
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GrplEmptyBoxTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplEmptyBoxTest001 start";
    std::vector<uint8_t> data;
    AppendUint32(data, UINT64_BYTES_NUM);
    AppendUint32(data, BOX_TYPE_GRPL);
    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetData(), data);

    // A generic HeifBox also emits an 8-byte box here, so check the empty group list through a
    // directly constructed HeifGrplBox instead of downcasting the parsed object.
    HeifGrplBox emptyGrpl;
    auto emptyStream = std::make_shared<HeifBufferInputStream>(nullptr, 0, false);
    HeifStreamReader emptyReader(emptyStream, 0, 0);
    ASSERT_EQ(emptyGrpl.ParseContent(emptyReader), heif_error_ok);
    ASSERT_TRUE(emptyGrpl.GetGroups().empty());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GrplEmptyBoxTest001 end";
}

/**
 * @tc.name: MetaWriteGrplTest001
 * @tc.desc: grpl is a child of meta and must be written by the container write path
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MetaWriteGrplTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MetaWriteGrplTest001 start";
    std::vector<uint8_t> grplData = MakeGrplBoxData(
        {MakeEntityGroupData(BOX_TYPE_ALTR, 29, {27, 21})});
    std::vector<uint8_t> data;
    AppendUint32(data, static_cast<uint32_t>(UINT64_BYTES_NUM + UINT32_BYTES_NUM + grplData.size()));
    AppendUint32(data, BOX_TYPE_META);
    AppendUint32(data, 0); // meta is a full box
    data.insert(data.end(), grplData.begin(), grplData.end());

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), data.size());
    ASSERT_EQ(writer.GetData(), data);

    const auto &children = box->GetChildren();
    ASSERT_EQ(children.size(), static_cast<size_t>(1));
    ASSERT_EQ(children[0]->GetBoxType(), BOX_TYPE_GRPL);
    ASSERT_EQ(children[0]->GetBoxSize(), grplData.size());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MetaWriteGrplTest001 end";
}

static void AppendUint64(std::vector<uint8_t> &data, uint64_t value)
{
    AppendUint32(data, static_cast<uint32_t>((value >> FOUR_BYTES_SHIFT) & 0xFFFFFFFF));
    AppendUint32(data, static_cast<uint32_t>(value & 0xFFFFFFFF));
}

static void AppendString(std::vector<uint8_t> &data, const std::string &value)
{
    for (char ch : value) {
        data.push_back(static_cast<uint8_t>(ch));
    }
    data.push_back(0);
}

static std::vector<uint8_t> MakeBoxData(uint32_t boxType, const std::vector<uint8_t> &content)
{
    std::vector<uint8_t> data;
    AppendUint32(data, static_cast<uint32_t>(UINT64_BYTES_NUM + content.size()));
    AppendUint32(data, boxType);
    data.insert(data.end(), content.begin(), content.end());
    return data;
}

static std::vector<uint8_t> MakeFullBoxData(uint32_t boxType, uint8_t version, uint32_t flags,
    const std::vector<uint8_t> &content)
{
    std::vector<uint8_t> fullContent;
    AppendUint32(fullContent, (static_cast<uint32_t>(version) << THREE_BYTES_SHIFT) | flags);
    fullContent.insert(fullContent.end(), content.begin(), content.end());
    return MakeBoxData(boxType, fullContent);
}

/**
 * @tc.name: MakeBoxCcstTest001
 * @tc.desc: ccst must be created by the box factory instead of falling back to the generic HeifBox,
 *           otherwise its payload is dropped when the file is rewritten
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeBoxCcstTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxCcstTest001 start";
    std::shared_ptr<HeifBox> ccst = HeifBox::MakeBox(BOX_TYPE_CCST);
    ASSERT_NE(ccst, nullptr);
    // A generic HeifBox keeps boxType_ == 0, so this also proves the factory mapping.
    ASSERT_EQ(ccst->GetBoxType(), BOX_TYPE_CCST);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxCcstTest001 end";
}

/**
 * @tc.name: ParseAndWriteCcstBoxTest001
 * @tc.desc: coding constraints are a 32 bit word whose reserved bits must be kept on rewrite
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseAndWriteCcstBoxTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteCcstBoxTest001 start";
    // 0x84000000 is the value written by a real HEIC writer: all_ref_pics_intra == 1.
    for (uint32_t constraints : {0x84000000U, 0x7C000003U}) {
        std::vector<uint8_t> content;
        AppendUint32(content, constraints);
        std::vector<uint8_t> data = MakeFullBoxData(BOX_TYPE_CCST, 0, 0, content);

        heif_error error = heif_error_ok;
        auto box = MakeBoxFromData(data, error);
        ASSERT_EQ(error, heif_error_ok);
        ASSERT_NE(box, nullptr);
        ASSERT_EQ(box->GetBoxType(), BOX_TYPE_CCST);
        ASSERT_EQ(box->GetBoxSize(), data.size());

        HeifStreamWriter writer;
        ASSERT_EQ(box->Write(writer), heif_error_ok);
        ASSERT_EQ(writer.GetData(), data);

        // HeifParser::Write re-infers the full box version first; that must not clear the flags or
        // the reserved bits of the coding constraints word.
        box->InferAllFullBoxVersion();
        HeifStreamWriter inferredWriter;
        ASSERT_EQ(box->Write(inferredWriter), heif_error_ok);
        ASSERT_EQ(inferredWriter.GetData(), data);

        auto ccstBox = std::static_pointer_cast<HeifCcstBox>(box);
        ASSERT_EQ(ccstBox->GetCodingConstraints(), constraints);
        ASSERT_EQ(ccstBox->GetMaxRefPerPic(), static_cast<uint8_t>((constraints >> 2) & 0x0F));
    }
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteCcstBoxTest001 end";
}

/**
 * @tc.name: SetCcstCodingConstraintsTest001
 * @tc.desc: max_ref_per_pic is a 4 bit field, a larger input must be clamped instead of overflowing
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, SetCcstCodingConstraintsTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: SetCcstCodingConstraintsTest001 start";
    HeifCcstBox ccstBox;
    ccstBox.SetCodingConstraints(true, false, 3);
    ASSERT_TRUE(ccstBox.GetAllRefPicsIntra());
    ASSERT_FALSE(ccstBox.GetIntraPredUsed());
    ASSERT_EQ(ccstBox.GetMaxRefPerPic(), 3);
    ASSERT_EQ(ccstBox.GetCodingConstraints(), 0x8000000CU);

    ccstBox.SetCodingConstraints(false, true, 200);
    ASSERT_FALSE(ccstBox.GetAllRefPicsIntra());
    ASSERT_TRUE(ccstBox.GetIntraPredUsed());
    ASSERT_EQ(ccstBox.GetMaxRefPerPic(), 15);
    ASSERT_EQ(ccstBox.GetCodingConstraints(), 0x4000003CU);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: SetCcstCodingConstraintsTest001 end";
}

/**
 * @tc.name: IpcoCcstPropertyRoundTripTest001
 * @tc.desc: ccst is an ipco property and must be written back by the container path
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, IpcoCcstPropertyRoundTripTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: IpcoCcstPropertyRoundTripTest001 start";
    std::vector<uint8_t> ccstContent;
    AppendUint32(ccstContent, 0x84000000);

    std::vector<uint8_t> content;
    std::vector<uint8_t> ccstData = MakeFullBoxData(BOX_TYPE_CCST, 0, 0, ccstContent);
    content.insert(content.end(), ccstData.begin(), ccstData.end());
    std::vector<uint8_t> data = MakeBoxData(BOX_TYPE_IPCO, content);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), data.size());
    ASSERT_EQ(writer.GetData(), data);

    const auto &children = box->GetChildren();
    ASSERT_EQ(children.size(), static_cast<size_t>(1));
    ASSERT_EQ(children[0]->GetBoxType(), BOX_TYPE_CCST);
    ASSERT_EQ(children[0]->GetBoxSize(), ccstData.size());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: IpcoCcstPropertyRoundTripTest001 end";
}

/**
 * @tc.name: ParseTruncatedCcstTest001
 * @tc.desc: a truncated ccst keeps the box so the ipma indices stay aligned, and the box is
 *           normalized to its fixed payload size when it is written back
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseTruncatedCcstTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseTruncatedCcstTest001 start";
    // A ccst without the version/flags word plus payload.
    std::vector<uint8_t> ccstData;
    AppendUint32(ccstData, 10);
    AppendUint32(ccstData, BOX_TYPE_CCST);
    AppendUint16(ccstData, 0);
    heif_error error = heif_error_ok;
    auto ccstBox = MakeBoxFromData(ccstData, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_EQ(ccstBox->GetBoxType(), BOX_TYPE_CCST);
    HeifStreamWriter ccstWriter;
    ASSERT_EQ(ccstBox->Write(ccstWriter), heif_error_ok);
    ASSERT_EQ(ccstWriter.GetDataSize(), static_cast<size_t>(16));
    ASSERT_EQ(std::static_pointer_cast<HeifCcstBox>(ccstBox)->GetCodingConstraints(), 0);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseTruncatedCcstTest001 end";
}

/**
 * @tc.name: MakeBoxDataEntryUrlTest001
 * @tc.desc: url is a dref entry and must be created by the box factory
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeBoxDataEntryUrlTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxDataEntryUrlTest001 start";
    std::shared_ptr<HeifBox> urlBox = HeifBox::MakeBox(BOX_TYPE_URL);
    ASSERT_NE(urlBox, nullptr);
    ASSERT_EQ(urlBox->GetBoxType(), BOX_TYPE_URL);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxDataEntryUrlTest001 end";
}

/**
 * @tc.name: ParseAndWriteDataEntryUrlTest001
 * @tc.desc: a self-contained url entry is a 12 byte full box; its flags word must not be dropped
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseAndWriteDataEntryUrlTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteDataEntryUrlTest001 start";
    // Bytes emitted by real HEIC and AVIF writers: size = 12, flags = 1 (self-contained).
    std::vector<uint8_t> selfContained;
    AppendUint32(selfContained, 12);
    AppendUint32(selfContained, BOX_TYPE_URL);
    AppendUint32(selfContained, 1);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(selfContained, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);
    // HeifParser::Write re-infers the full box version before writing, and the self-contained flag
    // has to survive that.
    box->InferAllFullBoxVersion();
    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), static_cast<size_t>(12));
    ASSERT_EQ(writer.GetData(), selfContained);
    ASSERT_TRUE(std::static_pointer_cast<HeifDataEntryUrlBox>(box)->IsSelfContained());

    // A non self-contained entry keeps the null terminated location string.
    const std::string location = "http";
    std::vector<uint8_t> withLocation;
    AppendUint32(withLocation, static_cast<uint32_t>(12 + location.size() + 1));
    AppendUint32(withLocation, BOX_TYPE_URL);
    AppendUint32(withLocation, 0);
    AppendString(withLocation, location);

    auto locatedBox = MakeBoxFromData(withLocation, error);
    ASSERT_EQ(error, heif_error_ok);
    HeifStreamWriter locatedWriter;
    ASSERT_EQ(locatedBox->Write(locatedWriter), heif_error_ok);
    ASSERT_EQ(locatedWriter.GetData(), withLocation);
    auto urlBox = std::static_pointer_cast<HeifDataEntryUrlBox>(locatedBox);
    ASSERT_FALSE(urlBox->IsSelfContained());
    ASSERT_EQ(urlBox->GetLocation(), location);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteDataEntryUrlTest001 end";
}

/**
 * @tc.name: DrefUrlEntryRoundTripTest001
 * @tc.desc: a dref whose only entry is url must round-trip byte for byte, which fails when the
 *           entry falls back to the generic HeifBox and loses its flags word
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, DrefUrlEntryRoundTripTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: DrefUrlEntryRoundTripTest001 start";
    std::vector<uint8_t> urlEntry;
    AppendUint32(urlEntry, 12);
    AppendUint32(urlEntry, BOX_TYPE_URL);
    AppendUint32(urlEntry, 1);

    std::vector<uint8_t> drefContent;
    AppendUint32(drefContent, 1);  // entry count
    drefContent.insert(drefContent.end(), urlEntry.begin(), urlEntry.end());
    std::vector<uint8_t> data = MakeFullBoxData(BOX_TYPE_DREF, 0, 0, drefContent);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), data.size());
    ASSERT_EQ(writer.GetData(), data);

    const auto &children = box->GetChildren();
    // dref keeps its entries in an internal list instead of children_, so only the byte layout is
    // asserted here; the entry type is covered by ParseAndWriteDataEntryUrlTest001.
    ASSERT_TRUE(children.empty());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: DrefUrlEntryRoundTripTest001 end";
}

static std::vector<uint8_t> MakeElstBoxData(uint8_t version, uint32_t flags,
    const std::vector<HeifElstBox::EditEntry> &entries)
{
    std::vector<uint8_t> content;
    AppendUint32(content, static_cast<uint32_t>(entries.size()));
    for (const auto &entry : entries) {
        if (version == HEIF_BOX_VERSION_ONE) {
            AppendUint64(content, entry.segmentDuration);
            AppendUint64(content, static_cast<uint64_t>(entry.mediaTime));
        } else {
            AppendUint32(content, static_cast<uint32_t>(entry.segmentDuration));
            AppendUint32(content, static_cast<uint32_t>(entry.mediaTime));
        }
        AppendUint16(content, static_cast<uint16_t>(entry.mediaRateInteger));
        AppendUint16(content, static_cast<uint16_t>(entry.mediaRateFraction));
    }
    return MakeFullBoxData(BOX_TYPE_ELST, version, flags, content);
}

/**
 * @tc.name: MakeBoxMovieStructureTest001
 * @tc.desc: edts, elst, tref and the free space boxes must be created by the box factory
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, MakeBoxMovieStructureTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxMovieStructureTest001 start";
    std::shared_ptr<HeifBox> edtsBox = HeifBox::MakeBox(BOX_TYPE_EDTS);
    ASSERT_NE(edtsBox, nullptr);
    ASSERT_EQ(edtsBox->GetBoxType(), BOX_TYPE_EDTS);

    std::shared_ptr<HeifBox> elstBox = HeifBox::MakeBox(BOX_TYPE_ELST);
    ASSERT_NE(elstBox, nullptr);
    ASSERT_EQ(elstBox->GetBoxType(), BOX_TYPE_ELST);

    std::shared_ptr<HeifBox> trefBox = HeifBox::MakeBox(BOX_TYPE_TREF);
    ASSERT_NE(trefBox, nullptr);
    ASSERT_EQ(trefBox->GetBoxType(), BOX_TYPE_TREF);

    std::shared_ptr<HeifBox> freeBox = HeifBox::MakeBox(BOX_TYPE_FREE);
    ASSERT_NE(freeBox, nullptr);
    ASSERT_EQ(freeBox->GetBoxType(), BOX_TYPE_FREE);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: MakeBoxMovieStructureTest001 end";
}

/**
 * @tc.name: EdtsElstVersionOneRoundTripTest001
 * @tc.desc: an AVIF style version 1 edit list must survive parse + write byte for byte, including
 *           the parsed flags and the 64 bit segment duration
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, EdtsElstVersionOneRoundTripTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: EdtsElstVersionOneRoundTripTest001 start";
    HeifElstBox::EditEntry entry;
    entry.segmentDuration = 90;
    entry.mediaTime = 0;
    entry.mediaRateInteger = 1;
    entry.mediaRateFraction = 0;
    std::vector<uint8_t> elstData = MakeElstBoxData(HEIF_BOX_VERSION_ONE, 1, {entry});
    std::vector<uint8_t> data = MakeBoxData(BOX_TYPE_EDTS, elstData);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);
    ASSERT_EQ(box->GetBoxType(), BOX_TYPE_EDTS);

    // HeifParser::Write re-infers every full box version before writing, and that must not
    // downgrade the parsed version 1 box.
    box->InferAllFullBoxVersion();

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), data.size());
    ASSERT_EQ(writer.GetData(), data);

    const auto &children = box->GetChildren();
    ASSERT_EQ(children.size(), static_cast<size_t>(1));
    auto elstBox = std::static_pointer_cast<HeifElstBox>(children[0]);
    ASSERT_EQ(elstBox->GetVersion(), HEIF_BOX_VERSION_ONE);
    ASSERT_EQ(elstBox->GetEntries().size(), static_cast<size_t>(1));
    ASSERT_EQ(elstBox->GetEntries()[0].segmentDuration, static_cast<uint64_t>(90));
    ASSERT_EQ(elstBox->GetEntries()[0].mediaRateInteger, 1);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: EdtsElstVersionOneRoundTripTest001 end";
}

/**
 * @tc.name: ElstSignedMediaTimeTest001
 * @tc.desc: media_time is signed and -1 marks an empty edit; it must be parsed and written as such
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ElstSignedMediaTimeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ElstSignedMediaTimeTest001 start";
    HeifElstBox::EditEntry emptyEdit;
    emptyEdit.segmentDuration = 1000;
    emptyEdit.mediaTime = -1;
    emptyEdit.mediaRateInteger = 1;
    emptyEdit.mediaRateFraction = 0;
    std::vector<uint8_t> data = MakeElstBoxData(HEIF_BOX_VERSION_ZERO, 0, {emptyEdit});

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetData(), data);

    auto elstBox = std::static_pointer_cast<HeifElstBox>(box);
    ASSERT_EQ(elstBox->GetEntries().size(), static_cast<size_t>(1));
    ASSERT_EQ(elstBox->GetEntries()[0].mediaTime, static_cast<int64_t>(-1));
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ElstSignedMediaTimeTest001 end";
}

/**
 * @tc.name: ElstInferVersionTest001
 * @tc.desc: a version 0 edit list whose segment duration does not fit 32 bits must be upgraded to
 *           version 1 by InferFullBoxVersion, and a fitting one must stay version 0
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ElstInferVersionTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ElstInferVersionTest001 start";
    // A segment duration that does not fit 32 bits cannot be described by the version 0 layout.
    HeifElstBox::EditEntry largeEntry;
    largeEntry.segmentDuration = 0x100000000ULL;
    largeEntry.mediaTime = 0;
    largeEntry.mediaRateInteger = 1;
    HeifElstBox largeElst;
    largeElst.SetEntries({largeEntry});
    largeElst.InferFullBoxVersion();
    ASSERT_EQ(largeElst.GetVersion(), HEIF_BOX_VERSION_ONE);
    HeifStreamWriter largeWriter;
    ASSERT_EQ(largeElst.Write(largeWriter), heif_error_ok);
    // header + version/flags + entry count + 64 bit duration + 64 bit media time + 2 x 16 bit rate
    ASSERT_EQ(largeWriter.GetDataSize(), static_cast<size_t>(36));

    HeifElstBox::EditEntry smallEntry;
    smallEntry.segmentDuration = 90;
    smallEntry.mediaTime = 0;
    smallEntry.mediaRateInteger = 1;
    std::vector<uint8_t> smallData = MakeElstBoxData(HEIF_BOX_VERSION_ZERO, 0, {smallEntry});
    heif_error error = heif_error_ok;
    auto smallBox = MakeBoxFromData(smallData, error);
    ASSERT_EQ(error, heif_error_ok);
    smallBox->InferAllFullBoxVersion();
    ASSERT_EQ(std::static_pointer_cast<HeifElstBox>(smallBox)->GetVersion(), HEIF_BOX_VERSION_ZERO);
    HeifStreamWriter smallWriter;
    ASSERT_EQ(smallBox->Write(smallWriter), heif_error_ok);
    ASSERT_EQ(smallWriter.GetData(), smallData);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ElstInferVersionTest001 end";
}

/**
 * @tc.name: ParseAndWriteTrefBoxTest001
 * @tc.desc: a tref box holds one child per reference type and must round-trip byte for byte
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseAndWriteTrefBoxTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteTrefBoxTest001 start";
    std::vector<uint8_t> thmbContent;
    AppendUint32(thmbContent, 2);
    std::vector<uint8_t> cdscContent;
    AppendUint32(cdscContent, 3);
    AppendUint32(cdscContent, 4);

    std::vector<uint8_t> content;
    std::vector<uint8_t> thmbData = MakeBoxData(fourcc_to_code("thmb"), thmbContent);
    std::vector<uint8_t> cdscData = MakeBoxData(fourcc_to_code("cdsc"), cdscContent);
    content.insert(content.end(), thmbData.begin(), thmbData.end());
    content.insert(content.end(), cdscData.begin(), cdscData.end());
    std::vector<uint8_t> data = MakeBoxData(BOX_TYPE_TREF, content);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);
    ASSERT_EQ(box->GetBoxType(), BOX_TYPE_TREF);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), data.size());
    ASSERT_EQ(writer.GetData(), data);

    auto trefBox = std::static_pointer_cast<HeifTrefBox>(box);
    ASSERT_EQ(trefBox->GetReferenceTypes(),
        std::vector<uint32_t>({fourcc_to_code("thmb"), fourcc_to_code("cdsc")}));
    ASSERT_EQ(trefBox->GetTrackIds(fourcc_to_code("thmb")), std::vector<uint32_t>({2}));
    ASSERT_EQ(trefBox->GetTrackIds(fourcc_to_code("cdsc")), std::vector<uint32_t>({3, 4}));
    ASSERT_TRUE(trefBox->GetTrackIds(fourcc_to_code("hint")).empty());
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteTrefBoxTest001 end";
}

/**
 * @tc.name: TrefReferenceCountLimitTest001
 * @tc.desc: a crafted tref with more children than the parse bound is rejected instead of growing
 *           the parsed object list without bound
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, TrefReferenceCountLimitTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: TrefReferenceCountLimitTest001 start";
    std::vector<uint8_t> thmbContent;
    AppendUint32(thmbContent, 2);
    std::vector<uint8_t> childData = MakeBoxData(fourcc_to_code("thmb"), thmbContent);
    std::vector<uint8_t> content;
    for (uint32_t index = 0; index <= HeifTrefBox::MAX_REFERENCE_COUNT; ++index) {
        content.insert(content.end(), childData.begin(), childData.end());
    }
    std::vector<uint8_t> data = MakeBoxData(BOX_TYPE_TREF, content);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_too_many_boxes);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: TrefReferenceCountLimitTest001 end";
}

/**
 * @tc.name: ParseAndWriteFreeSpaceTest001
 * @tc.desc: the free space payload is opaque padding that vendors also use for data, so it must be
 *           written back unchanged
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseAndWriteFreeSpaceTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteFreeSpaceTest001 start";
    std::vector<uint8_t> content = {0x01, 0x02, 0x03, 0x04};
    std::vector<uint8_t> data = MakeBoxData(BOX_TYPE_FREE, content);
    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);
    ASSERT_EQ(box->GetBoxType(), BOX_TYPE_FREE);

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetData(), data);
    ASSERT_EQ(std::static_pointer_cast<HeifFreeSpaceBox>(box)->GetData(), content);

    // An empty free box stays an empty box.
    std::vector<uint8_t> emptyData = MakeBoxData(BOX_TYPE_FREE, {});
    auto emptyBox = MakeBoxFromData(emptyData, error);
    ASSERT_EQ(error, heif_error_ok);
    HeifStreamWriter emptyWriter;
    ASSERT_EQ(emptyBox->Write(emptyWriter), heif_error_ok);
    ASSERT_EQ(emptyWriter.GetData(), emptyData);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseAndWriteFreeSpaceTest001 end";
}

/**
 * @tc.name: OversizedFreeSpaceTest001
 * @tc.desc: a free box larger than the preserve bound is parsed without buffering the payload and
 *           rewritten as an empty padding box
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, OversizedFreeSpaceTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: OversizedFreeSpaceTest001 start";
    const size_t payloadSize = HeifFreeSpaceBox::MAX_PRESERVED_SIZE + 4;
    std::vector<uint8_t> data;
    AppendUint32(data, static_cast<uint32_t>(UINT64_BYTES_NUM + payloadSize));
    AppendUint32(data, BOX_TYPE_FREE);
    data.resize(data.size() + payloadSize, 0xFF);

    heif_error error = heif_error_ok;
    auto box = MakeBoxFromData(data, error);
    ASSERT_EQ(error, heif_error_ok);
    ASSERT_NE(box, nullptr);
    ASSERT_TRUE(std::static_pointer_cast<HeifFreeSpaceBox>(box)->GetData().empty());

    HeifStreamWriter writer;
    ASSERT_EQ(box->Write(writer), heif_error_ok);
    ASSERT_EQ(writer.GetDataSize(), static_cast<size_t>(UINT64_BYTES_NUM));
    GTEST_LOG_(INFO) << "HeifParserBoxTest: OversizedFreeSpaceTest001 end";
}

/**
 * @tc.name: GetSampleDeltaTest001
 * @tc.desc: HeifSttsBox.GetSampleDelta must reject an empty table and resolve an index across
 *           entries, including sample counts that would wrap a 32 bit accumulator.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetSampleDeltaTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetSampleDeltaTest001 start";
    HeifSttsBox sttsBox;
    uint32_t delta = 0;
    EXPECT_EQ(sttsBox.GetSampleDelta(0, delta), heif_error_invalid_stts);

    sttsBox.entries_.push_back({2, 100});
    sttsBox.entries_.push_back({3, 200});
    EXPECT_EQ(sttsBox.GetSampleDelta(0, delta), heif_error_ok);
    EXPECT_EQ(delta, 100u);
    EXPECT_EQ(sttsBox.GetSampleDelta(1, delta), heif_error_ok);
    EXPECT_EQ(delta, 100u);
    EXPECT_EQ(sttsBox.GetSampleDelta(2, delta), heif_error_ok);
    EXPECT_EQ(delta, 200u);
    EXPECT_EQ(sttsBox.GetSampleDelta(4, delta), heif_error_ok);
    EXPECT_EQ(delta, 200u);
    EXPECT_EQ(sttsBox.GetSampleDelta(5, delta), heif_error_invalid_stts);

    // The accumulated count crosses UINT32_MAX, a 32 bit accumulator would resolve the last index
    // against the wrong entry.
    HeifSttsBox wrapBox;
    wrapBox.entries_.push_back({UINT32_MAX, 10});
    wrapBox.entries_.push_back({5, 20});
    EXPECT_EQ(wrapBox.GetSampleDelta(UINT32_MAX - 1, delta), heif_error_ok);
    EXPECT_EQ(delta, 10u);
    EXPECT_EQ(wrapBox.GetSampleDelta(UINT32_MAX, delta), heif_error_ok);
    EXPECT_EQ(delta, 20u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetSampleDeltaTest001 end";
}

/**
 * @tc.name: GetSampleSizeTest001
 * @tc.desc: HeifStszBox.GetSampleSize must reject an index outside the declared sample count and
 *           return the constant size or the table entry otherwise.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, GetSampleSizeTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetSampleSizeTest001 start";
    HeifStszBox stszBox;
    uint32_t sampleSize = 0;
    // Nothing was parsed yet, so every index is out of range.
    EXPECT_EQ(stszBox.GetSampleSize(0, sampleSize), heif_error_invalid_index);

    stszBox.sampleCount_ = 2;
    stszBox.sampleSize_ = 16;
    EXPECT_EQ(stszBox.GetSampleSize(0, sampleSize), heif_error_ok);
    EXPECT_EQ(sampleSize, 16u);
    EXPECT_EQ(stszBox.GetSampleSize(1, sampleSize), heif_error_ok);
    EXPECT_EQ(stszBox.GetSampleSize(2, sampleSize), heif_error_invalid_index);

    // sample_size == 0 means the file carries a table, and the table may be shorter than the count.
    stszBox.sampleSize_ = 0;
    stszBox.entrySizes_ = {8, 9};
    EXPECT_EQ(stszBox.GetSampleSize(1, sampleSize), heif_error_ok);
    EXPECT_EQ(sampleSize, 9u);
    stszBox.sampleCount_ = 4;
    EXPECT_EQ(stszBox.GetSampleSize(3, sampleSize), heif_error_invalid_index);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: GetSampleSizeTest001 end";
}

/**
 * @tc.name: ParseNonInterRefPicSetTest001
 * @tc.desc: ParseNonInterRefPicSet must refuse a picture count above the DPB limit, because the
 *           following delta arrays are then absent from the bitstream.
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserBoxTest, ParseNonInterRefPicSetTest001, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseNonInterRefPicSetTest001 start";
    HeifHvccBox heifHvccBox;
    // 6 leading zeros + terminating bit + 6 payload bits all set, so the first ue(v) decodes to 126.
    std::vector<uint8_t> oversizedNalUnits = {0x03, 0xF8, 0x00, 0x00};
    heifHvccBox.pos_ = 0;
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(oversizedNalUnits.size() * BIT_DEPTH_DIFF);
    RefPicSet oversizedRps;
    EXPECT_FALSE(heifHvccBox.ParseNonInterRefPicSet(oversizedNalUnits, oversizedRps));
    EXPECT_GT(oversizedRps.numNegativePics, 32u);

    // All bits set decodes two ue(v) of 0, which stays inside the limit.
    std::vector<uint8_t> validNalUnits(NAL_SIZE, 0xFF);
    heifHvccBox.pos_ = 0;
    heifHvccBox.boxBitLength_ = static_cast<uint32_t>(validNalUnits.size() * BIT_DEPTH_DIFF);
    RefPicSet validRps;
    EXPECT_TRUE(heifHvccBox.ParseNonInterRefPicSet(validNalUnits, validRps));
    EXPECT_EQ(validRps.numNegativePics, 0u);
    EXPECT_EQ(validRps.numPositivePics, 0u);
    GTEST_LOG_(INFO) << "HeifParserBoxTest: ParseNonInterRefPicSetTest001 end";
}

}
}