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

#ifndef PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_HDR_HDR_HELPER_H
#define PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_HDR_HDR_HELPER_H

#include "box/item_property_display_box.h"
#include "include/codec/SkCodec.h"
#include "ext_stream.h"
#ifdef USE_M133_SKIA
#include "include/core/SkStream.h"
#endif
#include "hdr_type.h"

namespace OHOS {
namespace ImagePlugin {
class HdrHelper {
public:
    static Media::ImageHdrType CheckHdrType(SkCodec* codec, uint32_t& offset);
    static void ValidateAndCorrectMetaData(Media::HdrMetadata& metadata, Media::ImageHdrType type);
    static bool GetMetadata(SkCodec* codec, Media::ImageHdrType type, Media::HdrMetadata& metadata);
    static bool CheckGainmapOffset(Media::ImageHdrType type, InputDataStream *stream, uint32_t& offset);
};

class HdrJpegPackerHelper {
public:
    static uint32_t SpliceHdrStream(sk_sp<SkData>& baseImage, sk_sp<SkData>& gainmapImage,
        SkWStream& output, Media::HdrMetadata& metadata,
        sk_sp<SkData> depthImage = nullptr);
    static uint32_t SpliceSdrDepthStream(sk_sp<SkData>& baseImage, sk_sp<SkData>& depthImage,
        SkWStream& output);
    static uint32_t SpliceMpfJpegStream(sk_sp<SkData>& baseImage,
        const std::vector<sk_sp<SkData>>& auxImages, SkWStream& output);
    static uint32_t SpliceLogHdrStream(sk_sp<SkData>& baseImage,
        SkWStream& output, Media::HdrMetadata& metadata);
    static sk_sp<SkData> SpliceXmpIntoJpeg(const uint8_t* jpegData, size_t jpegSize,
        const uint8_t* xmpData, size_t xmpSize);
    static std::vector<uint8_t> SpliceUrnIntoJpeg(const sk_sp<SkData>& jpegData,
                                                   const std::vector<uint8_t>& urnMarker);
private:
    static std::vector<uint8_t> PackVividMetadataMarker(Media::HdrMetadata& metadata);
    static std::vector<uint8_t> PackISOMetadataMarker(Media::HdrMetadata& metadata);
    static std::vector<uint8_t> PackBaseVividMarker(uint32_t gainmapOffset, uint32_t preOffset, uint32_t appSize);
    static std::vector<uint8_t> PackBaseMpfMarker(uint32_t baseSize, uint32_t gainmapSize, uint32_t appOffset,
        uint32_t depthSize = 0);
    static std::vector<uint8_t> PackBaseISOMarker();
    static std::vector<uint8_t> PackHdrMediaTypeMarker(Media::HdrMetadata& hdrMetadata);
    static uint32_t GetBaseVividMarkerSize();
    // Write the base image/gainmap blocks; they reuse the private marker packers above.
    static uint32_t WriteBaseImageBlock(sk_sp<SkData>& baseImage, uint32_t offset, uint32_t gainmapSize,
        sk_sp<SkData> depthImage, SkWStream& output);
    static uint32_t WriteGainmapImageBlock(sk_sp<SkData>& gainmapImage, const std::vector<uint8_t>& isoPack,
        const std::vector<uint8_t>& vividPack, const std::vector<uint8_t>& mediaTypeInfo, SkWStream& output);
};

class HdrHeifPackerHelper {
public:
    static bool PackIT35Info(Media::HdrMetadata& metadata, std::vector<uint8_t>& info);
};
} // namespace Media
} // namespace OHOS

#endif // PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_HDR_HDR_HELPER_H