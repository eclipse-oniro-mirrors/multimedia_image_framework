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
#include "gif_lzw_encoder.h"
#include "image_log.h"
#include "media_errors.h"
#include "securec.h"
#include <algorithm>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN
#undef LOG_TAG
#define LOG_TAG "GifLzwEncoder"

namespace OHOS {
namespace ImagePlugin {
using namespace Media;
namespace {
constexpr int BITS_IN_BYTE = 8;
constexpr int LZ_BITS = 12;
constexpr int LZ_MAX_CODE = 4095;
constexpr int FLUSH_OUTPUT = 4096;
constexpr int FIRST_CODE = 4097;
constexpr uint8_t MIN_LZW_CODE_BITS = 2;
}

uint32_t GifLzwEncoder::Reset(uint8_t colorBits)
{
    CHECK_ERROR_RETURN_RET(colorBits < 1 || colorBits > BITS_IN_BYTE, ERR_IMAGE_ENCODE_FAILED);
    colorBits_ = colorBits;
    lastCode_ = FIRST_CODE;
    clearCode_ = 1 << (std::max(MIN_LZW_CODE_BITS, colorBits_));
    eofCode_ = clearCode_ + 1;
    runningCode_ = eofCode_ + 1;
    runningBits_ = std::max(MIN_LZW_CODE_BITS, colorBits_) + 1;
    maxCode_ = 1 << runningBits_;
    crntShiftState_ = 0;
    crntShiftDWord_ = 0;
    outputLZWBuffer_[0] = 0;
    if (memset_s(dictionary_, sizeof(dictionary_), 0xFF, sizeof(dictionary_)) != EOK) {
        IMAGE_LOGE("GIF dictionary reset failed.");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    return SUCCESS;
}

int GifLzwEncoder::Find(uint32_t Key)
{
    int key = ((Key >> LZ_BITS) ^ Key) & 0x1FFF;
    uint32_t DKey;
    while ((DKey = (dictionary_[key] >> LZ_BITS)) != 0xFFFFFL) {
        if (Key == DKey) {
            return (dictionary_[key] & 0x0FFF);
        }
        key = static_cast<uint32_t>(key + 1) & 0x1FFF;
    }
    return -1;
}

void GifLzwEncoder::Insert(uint32_t Key, int Code)
{
    int key = ((Key >> LZ_BITS) ^ Key) & 0x1FFF;
    while ((dictionary_[key] >> LZ_BITS) != 0xFFFFFL) {
        key = static_cast<uint32_t>(key + 1) & 0x1FFF;
    }
    dictionary_[key] = (Key << LZ_BITS) | (static_cast<uint32_t>(Code) & 0x0FFF);
}

uint32_t GifLzwEncoder::EncodeFrame(const uint8_t *pixels, uint16_t width, uint16_t height, uint16_t stride,
    uint8_t colorBits, bool interlaced, GifByteBuffer &output, size_t limit)
{
    CHECK_ERROR_RETURN_RET(pixels == nullptr || width == 0 || height == 0 ||
        (stride != 0 && stride < width), ERR_IMAGE_ENCODE_FAILED);
    CHECK_ERROR_RETURN_RET(Reset(colorBits) != SUCCESS, ERR_IMAGE_ENCODE_FAILED);
    const uint8_t *pTmp = pixels;
    uint8_t bitsPerPixel = std::max(MIN_LZW_CODE_BITS, colorBits_);
    CHECK_ERROR_RETURN_RET_LOG(!output.Append(&bitsPerPixel, 1, limit), ERR_IMAGE_ENCODE_FAILED,
        "Write bits per pixel failed.");
    CHECK_ERROR_RETURN_RET_LOG(WriteCode(clearCode_, output, limit) != SUCCESS, ERR_IMAGE_ENCODE_FAILED,
        "Write clear code failed.");
    uint16_t rowStride = stride == 0 ? width : stride;
    static constexpr int START_ROWS[4] = {0, 4, 2, 1};
    static constexpr int ROW_STEPS[4] = {8, 8, 4, 2};
    int passes = interlaced ? 4 : 1;
    for (int pass = 0; pass < passes; pass++) {
        int first = interlaced ? START_ROWS[pass] : 0;
        int step = interlaced ? ROW_STEPS[pass] : 1;
        for (int row = first; row < height; row += step) {
            const uint8_t *line = pTmp + static_cast<size_t>(row) * rowStride;
            CHECK_ERROR_RETURN_RET_LOG(Encode(line, width, output, limit) != SUCCESS,
                ERR_IMAGE_ENCODE_FAILED, "Failed to encode GIF row.");
        }
    }
    if (WriteCode(lastCode_, output, limit)) {
        IMAGE_LOGE("Failed to write lastCode, aborted.");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    CHECK_ERROR_RETURN_RET_LOG(WriteCode(eofCode_, output, limit), ERR_IMAGE_ENCODE_FAILED,
        "Failed to write EOFCode, aborted.");
    if (WriteCode(FLUSH_OUTPUT, output, limit)) {
        IMAGE_LOGE("Failed to write flushCode, aborted.");
        return ERR_IMAGE_ENCODE_FAILED;
    }
    return SUCCESS;
}

uint32_t GifLzwEncoder::Encode(const uint8_t *buffer, int length, GifByteBuffer &output, size_t limit)
{
    int i = 0;
    int curChar;
    if (lastCode_ == FIRST_CODE) {
        curChar = buffer[i++];
    } else {
        curChar = lastCode_;
    }
    while (i < length) {
        uint8_t Pixel = buffer[i++];
        int newChar;
        uint32_t newKey = (((uint32_t)curChar) << BITS_IN_BYTE) + Pixel;
        if ((newChar = Find(newKey)) >= 0) {
            curChar = newChar;
            continue;
        }
        if (WriteCode(curChar, output, limit)) {
            IMAGE_LOGE("Failed to write.");
            return ERR_IMAGE_ENCODE_FAILED;
        }
        curChar = Pixel;
        if (runningCode_ >= LZ_MAX_CODE) {
            CHECK_ERROR_RETURN_RET_LOG(WriteCode(clearCode_, output, limit), ERR_IMAGE_ENCODE_FAILED,
                "Failed to write.");
            runningCode_ = eofCode_ + 1;
            runningBits_ = std::max(MIN_LZW_CODE_BITS, colorBits_) + 1;
            maxCode_ = 1 << runningBits_;
            if (memset_s(dictionary_, sizeof(dictionary_), 0xFF,
                sizeof(dictionary_)) != EOK) {
                IMAGE_LOGE("Encode memset_s failed");
                return ERR_IMAGE_ENCODE_FAILED;
            }
        } else {
            Insert(newKey, runningCode_++);
        }
    }
    lastCode_ = curChar;
    return SUCCESS;
}

uint32_t GifLzwEncoder::WriteCode(int Code, GifByteBuffer &output, size_t limit)
{
    uint32_t ret = SUCCESS;
    if (Code == FLUSH_OUTPUT) {
        while (crntShiftState_ > 0) {
            if (WriteByte(crntShiftDWord_ & 0xFF, output, limit)) {
                ret = ERROR;
            }
            crntShiftDWord_ >>= BITS_IN_BYTE;
            crntShiftState_ -= BITS_IN_BYTE;
        }
        crntShiftState_ = 0;
        if (WriteByte(FLUSH_OUTPUT, output, limit)) {
            ret = ERROR;
        }
    } else {
        crntShiftDWord_ |= static_cast<uint64_t>(Code) << crntShiftState_;
        crntShiftState_ += runningBits_;
        while (crntShiftState_ >= BITS_IN_BYTE) {
            if (WriteByte(crntShiftDWord_ & 0xFF, output, limit)) {
                ret = ERROR;
            }
            crntShiftDWord_ >>= BITS_IN_BYTE;
            crntShiftState_ -= BITS_IN_BYTE;
        }
    }
    if (runningCode_ >= maxCode_ && Code <= LZ_MAX_CODE) {
        maxCode_ = 1 << ++runningBits_;
    }
    return ret;
}

uint32_t GifLzwEncoder::WriteByte(int character, GifByteBuffer &output, size_t limit)
{
    if (character == FLUSH_OUTPUT) {
        if (outputLZWBuffer_[0] != 0 && !output.Append(outputLZWBuffer_, outputLZWBuffer_[0] + 1, limit)) {
            return ERR_IMAGE_ENCODE_FAILED;
        }
        outputLZWBuffer_[0] = 0;
        if (!output.Append(outputLZWBuffer_, 1, limit)) {
            return ERR_IMAGE_ENCODE_FAILED;
        }
    } else {
        if (outputLZWBuffer_[0] == 0xFF) {
            if (!output.Append(outputLZWBuffer_, outputLZWBuffer_[0] + 1, limit)) {
                return ERR_IMAGE_ENCODE_FAILED;
            }
            outputLZWBuffer_[0] = 0;
        }
        outputLZWBuffer_[++outputLZWBuffer_[0]] = character;
    }
    return SUCCESS;
}

} // namespace ImagePlugin
} // namespace OHOS
