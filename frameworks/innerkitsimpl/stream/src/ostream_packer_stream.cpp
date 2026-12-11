/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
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

#include "ostream_packer_stream.h"

#include "image_log.h"
#include "log_tags.h"

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_IMAGE

#undef LOG_TAG
#define LOG_TAG "OstreamPackerStream"

namespace OHOS {
namespace Media {

OstreamPackerStream::OstreamPackerStream(std::ostream &outputStream) : outputStream_(&outputStream) {}

bool OstreamPackerStream::Write(const uint8_t *buffer, uint32_t size)
{
    if ((buffer == nullptr) || (size == 0)) {
        IMAGE_LOGE("input parameter invalid.");
        return false;
    }
    outputStream_->write(reinterpret_cast<const char *>(buffer), size);
    // Disk-full and other stream errors must be reported to the caller, otherwise ImagePacker treats a
    // truncated output as success.
    if (outputStream_->fail()) {
        IMAGE_LOGE("write data failed, size:%{public}u, tellp:%{public}lld.",
            size, static_cast<long long>(outputStream_->tellp()));
        return false;
    }
    return true;
}

void OstreamPackerStream::Flush()
{
    if (outputStream_ != nullptr) {
        outputStream_->flush();
        // DFX: 刷新失败通常为磁盘满等底层写错误，此处仅记录日志。
        if (outputStream_->fail()) {
            IMAGE_LOGW("flush stream failed, tellp:%{public}lld.",
                static_cast<long long>(outputStream_->tellp()));
        }
    }
}

int64_t OstreamPackerStream::BytesWritten()
{
    if (outputStream_ == nullptr) {
        return 0;
    }
    std::streampos pos = outputStream_->tellp();
    // tellp() returns pos_type(-1) when the stream is in a failed state. Do not let -1 flow into
    // GetCurrentSize()/FinalizePacking(), where it would become SIZE_MAX or a bogus packed size.
    bool invalidPos = (pos == static_cast<std::streampos>(-1));
    CHECK_ERROR_RETURN_RET_LOG(invalidPos, 0, "tellp failed, stream is in a failed state.");
    return static_cast<int64_t>(pos);
}

ImagePlugin::OutputStreamType OstreamPackerStream::GetType()
{
    return ImagePlugin::OutputStreamType::OSTREAM_PACKER;
}
} // namespace Media
} // namespace OHOS
