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
#ifndef GIF_LZW_ENCODER_H
#define GIF_LZW_ENCODER_H

#include <cstddef>
#include <cstdint>
#include "gif_encode_buffer.h"

namespace OHOS {
namespace ImagePlugin {

// A frame-local CPU compressor. Output is explicit, with no dependency on GifEncoder or file I/O.
class GifLzwEncoder {
public:
    uint32_t Reset(uint8_t colorBits);
    uint32_t EncodeFrame(const uint8_t *pixels, uint16_t width, uint16_t height, uint16_t stride,
        uint8_t colorBits, bool interlaced, GifByteBuffer &output, size_t limit);

private:
    int Find(uint32_t key);
    void Insert(uint32_t key, int code);
    uint32_t Encode(const uint8_t *buffer, int length, GifByteBuffer &output, size_t limit);
    uint32_t WriteCode(int code, GifByteBuffer &output, size_t limit);
    uint32_t WriteByte(int value, GifByteBuffer &output, size_t limit);

    uint8_t colorBits_ = 8;
    int lastCode_ = 0;
    int eofCode_ = 0;
    int runningCode_ = 0;
    int clearCode_ = 0;
    int runningBits_ = 0;
    int maxCode_ = 0;
    int crntShiftState_ = 0;
    uint32_t crntShiftDWord_ = 0;
    uint32_t dictionary_[8192] {};
    uint8_t outputLZWBuffer_[256] {};
};

} // namespace ImagePlugin
} // namespace OHOS
#endif // GIF_LZW_ENCODER_H
