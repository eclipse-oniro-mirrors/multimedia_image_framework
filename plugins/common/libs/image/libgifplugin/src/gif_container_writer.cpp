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
#include "gif_container_writer.h"
#include "image_log.h"
#include "media_errors.h"
#include <algorithm>
#include <climits>

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN
#undef LOG_TAG
#define LOG_TAG "GifContainerWriter"

namespace OHOS {
namespace ImagePlugin {
using namespace Media;
namespace {
constexpr int BITS_IN_BYTE = 8;
const int EXTENSION_INTRODUCER = 0x21;
const int APPLICATION_EXTENSION_LABEL = 0xFF;
const int GRAPHIC_CONTROL_LABEL = 0xF9;
const int IMAGE_SEPARATOR = 0x2C;
const int DISPOSAL_METHOD_SHIFT_BIT = 2;
constexpr size_t XMP_TRAILER_SIZE = 258;
constexpr size_t BYTE_VALUE_COUNT = 256;
constexpr uint8_t MAX_SUB_BLOCK_SIZE = 255;

const uint8_t GIF89_STAMP[] = {0x47, 0x49, 0x46, 0x38, 0x39, 0x61};
const uint8_t APPLICATION_IDENTIFIER[] = {0x4E, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45};
const uint8_t APPLICATION_AUTENTICATION_CODE[] = {0x32, 0x2E, 0x30};
const uint8_t GIF_TRAILER[] = {0x3B};

} // namespace

void GifContainerWriter::Reset(OutputDataStream *stream)
{
    stream_ = stream;
    fileStarted_ = false;
    failed_ = false;
}

uint32_t GifContainerWriter::Begin(const GifFileInfo &info)
{
    CHECK_ERROR_RETURN_RET(failed_, ERR_IMAGE_ENCODE_FAILED);
    CHECK_ERROR_RETURN_RET(fileStarted_, SUCCESS);
    CHECK_ERROR_RETURN_RET(info.width == 0 || info.height == 0 || info.options == nullptr ||
        info.globalColorBits < 1 || info.globalColorBits > GIF_MAX_COLOR_BITS ||
        info.globalColorCount > GIF_PALETTE_SIZE ||
        (info.globalColorCount != 0 && info.globalPalette == nullptr), ERR_IMAGE_ENCODE_FAILED);
    // Logical screen fields: width, height, packed flags, background, aspect ratio.
    const uint8_t screen[] = {static_cast<uint8_t>(info.width), static_cast<uint8_t>(info.width >> BITS_IN_BYTE),
        static_cast<uint8_t>(info.height), static_cast<uint8_t>(info.height >> BITS_IN_BYTE),
        static_cast<uint8_t>(info.globalColorCount != 0 ? 0xF0 | (info.globalColorBits - 1) : 0),
        static_cast<uint8_t>(info.globalColorCount != 0 ? info.globalBackgroundIndex : 0), 0};
    bool written = Write(GIF89_STAMP, sizeof(GIF89_STAMP)) && Write(screen, sizeof(screen));
    CHECK_ERROR_RETURN_RET(!written, ERR_IMAGE_ENCODE_FAILED);
    if (info.globalColorCount != 0) {
        CHECK_ERROR_RETURN_RET(!Write(reinterpret_cast<const uint8_t *>(info.globalPalette),
            (1U << info.globalColorBits) * sizeof(ColorType)), ERR_IMAGE_ENCODE_FAILED);
    }
    const uint8_t header[] = {EXTENSION_INTRODUCER, APPLICATION_EXTENSION_LABEL, GIF_APPLICATION_ID_SIZE};
    const uint8_t loopBlock[] = {3, 1, static_cast<uint8_t>(info.loop),
        static_cast<uint8_t>(info.loop >> BITS_IN_BYTE), 0};
    written = Write(header, sizeof(header)) && Write(APPLICATION_IDENTIFIER, sizeof(APPLICATION_IDENTIFIER)) &&
        Write(APPLICATION_AUTENTICATION_CODE, sizeof(APPLICATION_AUTENTICATION_CODE)) &&
        Write(loopBlock, sizeof(loopBlock));
    CHECK_ERROR_RETURN_RET(!written, ERR_IMAGE_ENCODE_FAILED);
    uint32_t result = WriteExtensions(*info.options);
    fileStarted_ = result == SUCCESS;
    return result;
}

bool GifContainerWriter::WriteSubBlocks(const uint8_t *data, size_t size)
{
    while (size != 0) {
        uint8_t length = static_cast<uint8_t>(std::min<size_t>(size, MAX_SUB_BLOCK_SIZE));
        CHECK_ERROR_RETURN_RET(!Write(&length, 1) || !Write(data, length), false);
        data += length;
        size -= length;
    }
    const uint8_t terminator = 0;
    return Write(&terminator, 1);
}

uint32_t GifContainerWriter::WriteExtensions(const GifSessionOptions &options)
{
    if (!options.comment.empty()) {
        const uint8_t header[] = {EXTENSION_INTRODUCER, 0xFE};
        bool written = Write(header, sizeof(header)) && WriteSubBlocks(
            reinterpret_cast<const uint8_t *>(options.comment.data()), options.comment.size());
        CHECK_ERROR_RETURN_RET(!written, ERR_IMAGE_ENCODE_FAILED);
    }
    const uint8_t header[] = {EXTENSION_INTRODUCER, APPLICATION_EXTENSION_LABEL, GIF_APPLICATION_ID_SIZE};
    for (size_t i = 0; i < options.applicationExtensions.size(); ++i) {
        const auto &extension = options.applicationExtensions[i];
        bool written = Write(header, sizeof(header)) &&
            Write(extension.identifier.data(), extension.identifier.size()) &&
            WriteSubBlocks(extension.data.data(), extension.data.size());
        CHECK_ERROR_RETURN_RET(!written, ERR_IMAGE_ENCODE_FAILED);
    }
    if (!options.xmp.empty()) {
        // Adobe XMP Part 3: raw UTF-8 packet followed by the 258-byte resynchronization trailer.
        const uint8_t identifier[] = {'X', 'M', 'P', ' ', 'D', 'a', 't', 'a', 'X', 'M', 'P'};
        std::array<uint8_t, XMP_TRAILER_SIZE> trailer {};
        trailer[0] = 1;
        for (size_t i = 0; i < BYTE_VALUE_COUNT; i++) {
            trailer[i + 1] = static_cast<uint8_t>(MAX_SUB_BLOCK_SIZE - i);
        }
        bool written = Write(header, sizeof(header)) && Write(identifier, sizeof(identifier)) &&
            Write(reinterpret_cast<const uint8_t *>(options.xmp.data()), options.xmp.size()) &&
            Write(trailer.data(), trailer.size());
        CHECK_ERROR_RETURN_RET(!written, ERR_IMAGE_ENCODE_FAILED);
    }
    return SUCCESS;
}

uint32_t GifContainerWriter::WriteFrame(const GifEncodedFrame &frame)
{
    CHECK_ERROR_RETURN_RET(!fileStarted_ || frame.rect.width == 0 || frame.rect.height == 0 ||
        frame.colorBits < 1 || frame.colorBits > GIF_MAX_COLOR_BITS || frame.data.empty(), ERR_IMAGE_ENCODE_FAILED);
    CHECK_ERROR_RETURN_RET(!frame.useGlobalPalette &&
        (frame.palette == nullptr || frame.paletteSize != (1U << frame.colorBits)), ERR_IMAGE_ENCODE_FAILED);
    const uint8_t control[] = {EXTENSION_INTRODUCER, GRAPHIC_CONTROL_LABEL, 4,
        static_cast<uint8_t>((frame.disposal << DISPOSAL_METHOD_SHIFT_BIT) | (frame.hasTransparency ? 1 : 0)),
        static_cast<uint8_t>(frame.delay), static_cast<uint8_t>(frame.delay >> BITS_IN_BYTE),
        frame.transparentIndex, 0};
    const uint8_t image[] = {IMAGE_SEPARATOR,
        static_cast<uint8_t>(frame.rect.left), static_cast<uint8_t>(frame.rect.left >> BITS_IN_BYTE),
        static_cast<uint8_t>(frame.rect.top), static_cast<uint8_t>(frame.rect.top >> BITS_IN_BYTE),
        static_cast<uint8_t>(frame.rect.width), static_cast<uint8_t>(frame.rect.width >> BITS_IN_BYTE),
        static_cast<uint8_t>(frame.rect.height), static_cast<uint8_t>(frame.rect.height >> BITS_IN_BYTE),
        static_cast<uint8_t>((frame.useGlobalPalette ? 0 : 0x80 | (frame.colorBits - 1)) |
            (frame.interlaced ? 0x40 : 0))};
    bool written = Write(control, sizeof(control)) && Write(image, sizeof(image));
    CHECK_ERROR_RETURN_RET(!written, ERR_IMAGE_ENCODE_FAILED);
    if (!frame.useGlobalPalette) {
        CHECK_ERROR_RETURN_RET(!Write(reinterpret_cast<const uint8_t *>(frame.palette.get()),
            frame.paletteSize * sizeof(ColorType)), ERR_IMAGE_ENCODE_FAILED);
    }
    return Write(frame.data.data(), frame.data.size()) ? SUCCESS : ERR_IMAGE_ENCODE_FAILED;
}

uint32_t GifContainerWriter::End()
{
    CHECK_ERROR_RETURN_RET(!fileStarted_, ERR_IMAGE_ENCODE_FAILED);
    return Write(GIF_TRAILER, sizeof(GIF_TRAILER)) ? SUCCESS : ERR_IMAGE_ENCODE_FAILED;
}

bool GifContainerWriter::Write(const uint8_t *data, size_t size)
{
    CHECK_ERROR_RETURN_RET(stream_ == nullptr || failed_ || size > UINT32_MAX ||
        (data == nullptr && size != 0), false);
    CHECK_ERROR_RETURN_RET(size == 0, true);
    if (!stream_->Write(data, static_cast<uint32_t>(size))) {
        failed_ = true;
        return false;
    }
    return true;
}

} // namespace ImagePlugin
} // namespace OHOS
