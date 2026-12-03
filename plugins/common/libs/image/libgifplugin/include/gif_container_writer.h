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
#ifndef GIF_CONTAINER_WRITER_H
#define GIF_CONTAINER_WRITER_H

#include "gif_encode_types.h"

namespace OHOS {
namespace ImagePlugin {

struct GifFileInfo {
    uint16_t width = 0;
    uint16_t height = 0;
    uint16_t loop = 0;
    const ColorType *globalPalette = nullptr;
    uint16_t globalColorCount = 0;
    uint8_t globalColorBits = 1;
    uint8_t globalBackgroundIndex = 0;
    const GifSessionOptions *options = nullptr;
};

// The caller owns the stream and keeps it alive through FinalizeEncode.
class GifContainerWriter {
public:
    void Reset(OutputDataStream *stream = nullptr);
    uint32_t Begin(const GifFileInfo &info);
    uint32_t WriteFrame(const GifEncodedFrame &frame);
    uint32_t End();
    bool Write(const uint8_t *data, size_t size);

private:
    uint32_t WriteExtensions(const GifSessionOptions &options);
    bool WriteSubBlocks(const uint8_t *data, size_t size);
    OutputDataStream *stream_ = nullptr;
    bool fileStarted_ = false;
    bool failed_ = false;
};

} // namespace ImagePlugin
} // namespace OHOS
#endif // GIF_CONTAINER_WRITER_H
