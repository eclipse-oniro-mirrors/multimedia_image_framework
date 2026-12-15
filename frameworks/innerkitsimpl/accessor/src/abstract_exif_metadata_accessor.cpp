/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstdint>

#include "abstract_exif_metadata_accessor.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "AbstractExifMetadataAccessor"

namespace OHOS {
namespace Media {
AbstractExifMetadataAccessor::AbstractExifMetadataAccessor(std::shared_ptr<MetadataStream> &stream)
    : imageStream_(stream)
{}

AbstractExifMetadataAccessor::~AbstractExifMetadataAccessor() {}

bool AbstractExifMetadataAccessor::Create()
{
    if (exifMetadata_ == nullptr) {
        exifMetadata_ = std::make_shared<ExifMetadata>();
    }

    return exifMetadata_->CreateExifdata();
}

bool AbstractExifMetadataAccessor::WriteToOutput(SkWStream &output)
{
    if (imageStream_ == nullptr) {
        return false;
    }

    return output.write(imageStream_->GetAddr(), imageStream_->GetSize());
}

std::shared_ptr<ExifMetadata> AbstractExifMetadataAccessor::Get()
{
    return exifMetadata_;
}

void AbstractExifMetadataAccessor::Set(std::shared_ptr<ExifMetadata> &ptr)
{
    exifMetadata_ = ptr;
}

std::shared_ptr<MetadataStream> AbstractExifMetadataAccessor::GetOutputStream()
{
    return imageStream_;
}

uint32_t AbstractExifMetadataAccessor::GetFilterArea(const std::vector<std::string> &exifKeys,
                                                     std::vector<std::pair<uint32_t, uint32_t>> &ranges)
{
    uint32_t ret = Read();
    bool cond = ret != SUCCESS;
    CHECK_DEBUG_RETURN_RET_LOG(cond, E_NO_EXIF_TAG, "Failed to read the exif info.");
    if (exifMetadata_ == nullptr) {
        return E_NO_EXIF_TAG;
    }
    exifMetadata_->GetFilterArea(exifKeys, ranges);
    cond = ranges.empty();
    CHECK_ERROR_RETURN_RET(cond, E_NO_EXIF_TAG);
    for (auto& range : ranges) {
        long tiffOffset = GetTiffOffset();
        uint64_t absoluteOffset = static_cast<uint64_t>(range.first) + static_cast<uint64_t>(tiffOffset);
        bool invalidOffset = tiffOffset < 0 || absoluteOffset > UINT32_MAX;
        CHECK_ERROR_RETURN_RET_LOG(invalidOffset, E_NO_EXIF_TAG,
            "Failed to get filter area, the range offset exceeds UINT32_MAX.");
        range.first = static_cast<uint32_t>(absoluteOffset);
    }
    return SUCCESS;
}

} // namespace Media
} // namespace OHOS
