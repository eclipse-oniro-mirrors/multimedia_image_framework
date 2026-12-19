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
#include "heif_image.h"
#include "heif_parser.h"
#include "item_movie_box.h"
#include "item_property_hvcc_box.h"

using namespace testing::ext;
namespace OHOS {
namespace ImagePlugin {
class HeifParserSizeTest : public testing::Test {
public:
    HeifParserSizeTest() {}
    ~HeifParserSizeTest() {}
};

/**
 * @tc.name: GetHeifsDecoderImageSizeTest003
 * @tc.desc: Test the SPS hidden behind a non SPS NAL of the same type 33 array is still used
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserSizeTest, GetHeifsDecoderImageSizeTest003, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserSizeTest: GetHeifsDecoderImageSizeTest003 start";
    //Coded size 1920x1088 with conf_win_bottom_offset 4 in 4:2:0, the output size is 1920x1080.
    std::vector<uint8_t> spsData = {0x42, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x78, 0xa0, 0x03, 0xc0, 0x80, 0x11, 0x07, 0xcb};
    //A VPS copy whose NAL header declares type 32, placed first inside the type 33 array.
    std::vector<uint8_t> vpsData = {0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00};
    auto hvcc = std::make_shared<HeifHvccBox>();
    HvccNalArray nalArray;
    nalArray.nalUnitType = 33;
    nalArray.nalUnits.push_back(vpsData);
    nalArray.nalUnits.push_back(spsData);
    hvcc->nalArrays_.push_back(nalArray);
    auto hvc1 = std::make_shared<HeifHvc1Box>();
    hvc1->hvccBox_ = hvcc;
    auto stsd = std::make_shared<HeifStsdBox>();
    stsd->entries_.emplace_back(hvc1);

    HeifParser heifParser;
    heifParser.stsdBox_ = stsd;
    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_EQ(heifParser.GetHeifsDecoderImageSize(width, height), heif_error_ok);
    ASSERT_EQ(width, 1920);
    ASSERT_EQ(height, 1080);
    GTEST_LOG_(INFO) << "HeifParserSizeTest: GetHeifsDecoderImageSizeTest003 end";
}

/**
 * @tc.name: GetHeifsDecoderImageSizeTest004
 * @tc.desc: Test several SPS NALs in the box keep returning the cropped SPS size
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserSizeTest, GetHeifsDecoderImageSizeTest004, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserSizeTest: GetHeifsDecoderImageSizeTest004 start";
    //Coded size 1920x1088 with conf_win_bottom_offset 4 in 4:2:0, the output size is 1920x1080.
    std::vector<uint8_t> spsData = {0x42, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x78, 0xa0, 0x03, 0xc0, 0x80, 0x11, 0x07, 0xcb};
    auto hvcc = std::make_shared<HeifHvccBox>();
    HvccNalArray nalArray;
    nalArray.nalUnitType = 33;
    nalArray.nalUnits.push_back(spsData);
    nalArray.nalUnits.push_back(spsData);
    hvcc->nalArrays_.push_back(nalArray);
    auto hvc1 = std::make_shared<HeifHvc1Box>();
    hvc1->hvccBox_ = hvcc;
    auto stsd = std::make_shared<HeifStsdBox>();
    stsd->entries_.emplace_back(hvc1);

    HeifParser heifParser;
    heifParser.stsdBox_ = stsd;
    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_EQ(heifParser.GetHeifsDecoderImageSize(width, height), heif_error_ok);
    ASSERT_EQ(width, 1920);
    ASSERT_EQ(height, 1080);
    GTEST_LOG_(INFO) << "HeifParserSizeTest: GetHeifsDecoderImageSizeTest004 end";
}

/**
 * @tc.name: GetHeifsDecoderImageSizeTest005
 * @tc.desc: Test the largest SPS of the box is used when a smaller SPS comes first
 * @tc.type: FUNC
 */
HWTEST_F(HeifParserSizeTest, GetHeifsDecoderImageSizeTest005, TestSize.Level3)
{
    GTEST_LOG_(INFO) << "HeifParserSizeTest: GetHeifsDecoderImageSizeTest005 start";
    //Coded size 512x512.
    std::vector<uint8_t> smallSpsData = {0X42, 0X01, 0X01, 0X03, 0X70, 0X00, 0X00, 0X03, 0X00, 0X90, 0X00,
        0X00, 0X03, 0X00, 0X00, 0X03, 0X00, 0X5a, 0Xa0, 0X04, 0X02, 0X00, 0X80, 0X59, 0X6e, 0Xa4, 0X92,
        0X9a, 0Xe6, 0Xc0, 0X80, 0X00, 0X00, 0X03, 0X00, 0X80, 0X00, 0X00, 0X03, 0X00, 0X84, 0x22, 0X00,
        0X01, 0x00, 0x07};
    //Coded size 1920x1088 with conf_win_bottom_offset 4 in 4:2:0, the output size is 1920x1080.
    std::vector<uint8_t> largeSpsData = {0x42, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x78, 0xa0, 0x03, 0xc0, 0x80, 0x11, 0x07, 0xcb};
    auto hvcc = std::make_shared<HeifHvccBox>();
    HvccNalArray nalArray;
    nalArray.nalUnitType = 33;
    nalArray.nalUnits.push_back(smallSpsData);
    nalArray.nalUnits.push_back(largeSpsData);
    hvcc->nalArrays_.push_back(nalArray);
    auto hvc1 = std::make_shared<HeifHvc1Box>();
    hvc1->hvccBox_ = hvcc;
    auto stsd = std::make_shared<HeifStsdBox>();
    stsd->entries_.emplace_back(hvc1);

    HeifParser heifParser;
    heifParser.stsdBox_ = stsd;
    uint32_t width = 0;
    uint32_t height = 0;
    ASSERT_EQ(heifParser.GetHeifsDecoderImageSize(width, height), heif_error_ok);
    ASSERT_EQ(width, 1920);
    ASSERT_EQ(height, 1080);
    GTEST_LOG_(INFO) << "HeifParserSizeTest: GetHeifsDecoderImageSizeTest005 end";
}
} // namespace ImagePlugin
} // namespace OHOS
