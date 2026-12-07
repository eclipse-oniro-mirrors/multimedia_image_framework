/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#ifndef FRAMEWORKS_INNERKITSIMPL_ACCESSOR_INCLUDE_HEIF_XMP_METADATA_ACCESSOR_H
#define FRAMEWORKS_INNERKITSIMPL_ACCESSOR_INCLUDE_HEIF_XMP_METADATA_ACCESSOR_H

#include "heif_parser.h"
#include "metadata_stream.h"
#include "xmp_metadata_accessor.h"

namespace OHOS {
namespace Media {
class HeifXmpMetadataAccessor : public XMPMetadataAccessor {
public:
    explicit HeifXmpMetadataAccessor(std::shared_ptr<MetadataStream> &stream);
    ~HeifXmpMetadataAccessor() override;

    uint32_t Read() override;
    uint32_t Write() override;

private:
    bool GetXmpItemData(std::shared_ptr<ImagePlugin::HeifParser> &parser, std::vector<uint8_t> &xmpData);
    bool GetXmpItemIdByHeifParser(std::shared_ptr<ImagePlugin::HeifParser> &parser,
        ImagePlugin::heif_item_id &xmpItemId);
    uint32_t WriteMetadata(const std::vector<uint8_t> &xmpData);

    std::shared_ptr<MetadataStream> imageStream_ = nullptr;
};
} // namespace Media
} // namespace OHOS

#endif // FRAMEWORKS_INNERKITSIMPL_ACCESSOR_INCLUDE_HEIF_XMP_METADATA_ACCESSOR_H
