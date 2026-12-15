/*
 * Copyright (C) 2023 Huawei Device Co., Ltd.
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

#include "svg_decoder.h"

#include <new>
#include <sstream>
#include <thread>
#include <vector>
#include "include/core/SkBitmap.h"
#include "include/core/SkCanvas.h"
#include "include/core/SkImageInfo.h"
#include "image_trace.h"
#include "image_log.h"
#include "image_system_properties.h"
#include "image_utils.h"
#include "media_errors.h"
#include "securec.h"
#if !defined(IOS_PLATFORM) && !defined(ANDROID_PLATFORM)
#include "surface_buffer.h"
#endif

#undef LOG_DOMAIN
#define LOG_DOMAIN LOG_TAG_DOMAIN_ID_PLUGIN

#undef LOG_TAG
#define LOG_TAG "SvgDecoder"

namespace OHOS {
namespace ImagePlugin {
using namespace MultimediaPlugin;
using namespace Media;
namespace {
constexpr uint32_t SVG_IMAGE_NUM = 1;
constexpr uint32_t SVG_BYTES_PER_PIXEL = 4;
constexpr size_t MAX_STREAM_SIZE = 300 * 1024 * 1024;
constexpr uint32_t SVG_COLOR_ATTR_WIDTH = 6;
constexpr uint32_t SVG_COLOR_MASK = 0xFFFFFF;
const std::string SVG_FILL_COLOR_ATTR = "fill";
const std::string SVG_STROKE_COLOR_ATTR = "stroke";
static constexpr uint32_t DEFAULT_RESIZE_PERCENTAGE = 100;
static constexpr float FLOAT_HALF = 0.5f;

static inline uint32_t Float2UInt32(float val)
{
    return static_cast<uint32_t>(val + FLOAT_HALF);
}

#if !defined(_WIN32) && !defined(_APPLE) && !defined(ANDROID_PLATFORM) && !defined(IOS_PLATFORM)
bool AllocShareBufferInner(DecodeContext &context, uint64_t byteCount)
{
    uint32_t id = context.pixelmapUniqueId_;
    std::stringstream sstream;
    sstream << "SVG RawData, uniqueId: " << std::this_thread::get_id() << '_' << std::to_string(getpid()) <<
        '_' << std::to_string(id);
    std::string name = sstream.str();
    int fd = AshmemCreate(name.c_str(), byteCount);
    bool cond = (fd < 0);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[AllocShareBuffer] create fail");

    int result = AshmemSetProt(fd, PROT_READ | PROT_WRITE);
    if (result < 0) {
        IMAGE_LOGE("[AllocShareBuffer] set fail");
        ::close(fd);
        return false;
    }

    void* ptr = ::mmap(nullptr, byteCount, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        IMAGE_LOGE("[AllocShareBuffer] map fail");
        ::close(fd);
        return false;
    }

    context.pixelsBuffer.buffer = ptr;
    void *fdBuffer = new (std::nothrow) int32_t();
    if (fdBuffer == nullptr) {
        IMAGE_LOGE("[AllocShareBuffer] new fdBuffer fail");
        ::munmap(ptr, byteCount);
        ::close(fd);
        context.pixelsBuffer.buffer = nullptr;
        return false;
    }

    *static_cast<int32_t *>(fdBuffer) = fd;
    context.pixelsBuffer.context = fdBuffer;
    context.pixelsBuffer.bufferSize = byteCount;
    context.allocatorType = AllocatorType::SHARE_MEM_ALLOC;
    context.freeFunc = nullptr;

    IMAGE_LOGD("[AllocShareBuffer] OUT");
    return true;
}
#endif

bool AllocShareBuffer(DecodeContext &context, uint64_t byteCount)
{
    IMAGE_LOGD("[AllocShareBuffer] IN byteCount=%{public}llu",
        static_cast<unsigned long long>(byteCount));

    bool cond = (byteCount > PIXEL_MAP_MAX_RAM_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[AllocShareBuffer] pixelmap buffer size %{public}llu out of max size",
        static_cast<unsigned long long>(byteCount));
#if !defined(_WIN32) && !defined(_APPLE) && !defined(ANDROID_PLATFORM) && !defined(IOS_PLATFORM)
    return AllocShareBufferInner(context, byteCount);
#else
    IMAGE_LOGE("[AllocShareBuffer] Not support Ashmem!");
    return false;
#endif
}

bool AllocDmaBuffer(DecodeContext &context, uint64_t byteCount, SkSize &svgSize)
{
    IMAGE_LOGD("[AllocDmaBuffer] IN byteCount=%{public}llu",
        static_cast<unsigned long long>(byteCount));
    bool cond = (byteCount > PIXEL_MAP_MAX_RAM_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[AllocDmaBuffer] pixelmap buffer size %{public}llu out of max size",
        static_cast<unsigned long long>(byteCount));
#if !defined(_WIN32) && !defined(_APPLE) && !defined(ANDROID_PLATFORM) && !defined(IOS_PLATFORM)
    sptr<SurfaceBuffer> sb = SurfaceBuffer::Create();
    BufferRequestConfig requestConfig = {
        .width = svgSize.width(),
        .height = svgSize.height(),
        .strideAlignment = 0x8, // set 0x8 as default value to alloc SurfaceBufferImpl
        .format = GRAPHIC_PIXEL_FMT_RGBA_8888, // PixelFormat
        .usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_DMA,
        .timeout = 0,
        .colorGamut = GraphicColorGamut::GRAPHIC_COLOR_GAMUT_SRGB,
        .transform = GraphicTransformType::GRAPHIC_ROTATE_NONE,
    };
    if (context.useNoPadding) {
        requestConfig.usage |= BUFFER_USAGE_PREFER_NO_PADDING | BUFFER_USAGE_ALLOC_NO_IPC;
    }
    GSError ret = sb->Alloc(requestConfig);
    cond = (ret != GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "SurfaceBuffer Alloc failed, %{public}s", GSErrorStr(ret).c_str());
    void* nativeBuffer = sb.GetRefPtr();
    int32_t err = ImageUtils::SurfaceBuffer_Reference(nativeBuffer);
    cond = (err != OHOS::GSERROR_OK);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "NativeBufferReference failed");

    context.pixelsBuffer.buffer = sb->GetVirAddr();
    context.pixelsBuffer.context = nativeBuffer;
    context.pixelsBuffer.bufferSize = byteCount;
    context.allocatorType = AllocatorType::DMA_ALLOC;
    context.freeFunc = nullptr;

    IMAGE_LOGD("[AllocDmaBuffer] OUT");
    return true;
#else
    IMAGE_LOGE("[AllocDmaBuffer] Not support dma!");
    return false;
#endif
}

bool AllocHeapBuffer(DecodeContext &context, uint64_t byteCount)
{
    IMAGE_LOGD("[AllocHeapBuffer] IN byteCount=%{public}llu",
        static_cast<unsigned long long>(byteCount));

    bool cond = (byteCount > PIXEL_MAP_MAX_RAM_SIZE);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[AllocHeapBuffer] pixelmap buffer size %{public}llu out of max size",
        static_cast<unsigned long long>(byteCount));

    auto outputBuffer = malloc(byteCount);
    cond = (outputBuffer == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[AllocHeapBuffer] alloc buffer size:[%{public}llu] failed.",
        static_cast<unsigned long long>(byteCount));

    if (memset_s(outputBuffer, byteCount, 0, byteCount) != EOK) {
        IMAGE_LOGE("[AllocHeapBuffer] memset buffer failed.");
        free(outputBuffer);
        outputBuffer = nullptr;
        return false;
    }

    context.pixelsBuffer.buffer = outputBuffer;
    context.pixelsBuffer.bufferSize = byteCount;
    context.pixelsBuffer.context = nullptr;
    context.allocatorType = AllocatorType::HEAP_ALLOC;
    context.freeFunc = nullptr;

    IMAGE_LOGD("[AllocHeapBuffer] OUT");
    return true;
}

SkImageInfo MakeImageInfo(const PixelDecodeOptions &opts)
{
    int width = opts.desiredSize.width;
    int height = opts.desiredSize.height;
    SkColorType colorType = SkColorType::kRGBA_8888_SkColorType;
    SkAlphaType alphaType = SkAlphaType::kPremul_SkAlphaType;
    return SkImageInfo::Make(width, height, colorType, alphaType);
}
} // namespace

SvgDecoder::SvgDecoder()
{
    IMAGE_LOGD("[Create] IN");

    IMAGE_LOGD("[Create] OUT");
}

SvgDecoder::~SvgDecoder()
{
    IMAGE_LOGD("[Release] IN");

    Reset();

    IMAGE_LOGD("[Release] OUT");
}

void SvgDecoder::SetSource(InputDataStream &sourceStream)
{
    IMAGE_LOGD("[SetSource] IN");

    Reset();

    inputStreamPtr_ = &sourceStream;
    state_ = SvgDecodingState::SOURCE_INITED;

    IMAGE_LOGD("[SetSource] OUT");
}

void SvgDecoder::Reset()
{
    IMAGE_LOGD("[Reset] IN");

    state_ = SvgDecodingState::UNDECIDED;

    if (svgDom_) {
        svgDom_->setContainerSize(svgSize_);
    }

    svgDom_ = nullptr;
    svgStream_ = nullptr;
    streamData_ = nullptr;
    inputStreamPtr_ = nullptr;

    svgSize_.setEmpty();

    PixelDecodeOptions opts;
    opts_ = opts;

    IMAGE_LOGD("[Reset] OUT");
}

static SkSVGResourceLimits ConvertLevelToSkResourceLimits(OHOS::Media::SVGResourceLimitLevel level)
{
    switch (level) {
        case OHOS::Media::SVG_RESOURCE_LIMIT_LOW:
            return SkSVGResourceLimits::MakePreset(SkSVGResourceLimits::Preset::kLarge);
        case OHOS::Media::SVG_RESOURCE_LIMIT_MEDIUM:
            return SkSVGResourceLimits::MakePreset(SkSVGResourceLimits::Preset::kMedium);
        case OHOS::Media::SVG_RESOURCE_LIMIT_HIGH:
            return SkSVGResourceLimits::MakePreset(SkSVGResourceLimits::Preset::kSmall);
        default:
            return SkSVGResourceLimits::MakePreset(SkSVGResourceLimits::Preset::kLarge);
    }
}
 
uint32_t SvgDecoder::SetSVGLimits(SVGResourceLimitLevel level)
{
    IMAGE_LOGD("[SetSVG] IN");
    svgResourceLimitLevel_ = level;
    IMAGE_LOGI("[SetSVG] svgResourceLimitLevel_ stored: %{public}d", static_cast<int>(svgResourceLimitLevel_));
    IMAGE_LOGD("[SetSVG] OUT");
    return Media::SUCCESS;
}

uint32_t SvgDecoder::SetDecodeOptions(uint32_t index, const PixelDecodeOptions &opts, PlImageInfo &info)
{
    bool cond = (index >= SVG_IMAGE_NUM);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERR_IMAGE_INVALID_PARAMETER,
        "[SetDecodeOptions] decode image index[%{public}u], out of range[%{public}u].", index, SVG_IMAGE_NUM);

    IMAGE_LOGD("[SetDecodeOptions] IN index=%{public}u, pixelFormat=%{public}d, alphaType=%{public}d, "
        "colorSpace=%{public}d, size=(%{public}u, %{public}u), state=%{public}d", index,
        static_cast<int32_t>(opts.desiredPixelFormat), static_cast<int32_t>(opts.desireAlphaType),
        static_cast<int32_t>(opts.desiredColorSpace), opts.desiredSize.width, opts.desiredSize.height, state_);

    cond = (state_ < SvgDecodingState::SOURCE_INITED);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERR_MEDIA_INVALID_OPERATION,
        "[SetDecodeOptions] set decode options failed for state %{public}d.", state_);

    if (state_ >= SvgDecodingState::IMAGE_DECODING) {
        state_ = SvgDecodingState::SOURCE_INITED;
    }

    if (state_ < SvgDecodingState::BASE_INFO_PARSED) {
        uint32_t ret = DoDecodeHeader();
        if (ret != Media::SUCCESS) {
            IMAGE_LOGE("[SetDecodeOptions] decode header error on set decode options, ret:%{public}u.", ret);
            state_ = SvgDecodingState::BASE_INFO_PARSING;
            return ret;
        }

        state_ = SvgDecodingState::BASE_INFO_PARSED;
    }

    // only state SvgDecodingState::BASE_INFO_PARSED can go here.
    uint32_t ret = DoSetDecodeOptions(index, opts, info);
    if (ret != Media::SUCCESS) {
        IMAGE_LOGE("[SetDecodeOptions] do set decode options failed, ret:%{public}u.", ret);
        state_ = SvgDecodingState::BASE_INFO_PARSING;
        return ret;
    }

    state_ = SvgDecodingState::IMAGE_DECODING;

    IMAGE_LOGD("[SetDecodeOptions] OUT");
    return Media::SUCCESS;
}

uint32_t SvgDecoder::Decode(uint32_t index, DecodeContext &context)
{
    ImageTrace imageTrace("SvgDecoder::Decode, index:%u", index);
    bool cond = (index >= SVG_IMAGE_NUM);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERR_IMAGE_INVALID_PARAMETER,
        "[Decode] decode image index[%{public}u], out of range[%{public}u].", index, SVG_IMAGE_NUM);

    IMAGE_LOGD("[Decode] IN index=%{public}u", index);

    cond = (state_ < SvgDecodingState::IMAGE_DECODING);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERR_MEDIA_INVALID_OPERATION,
        "[Decode] decode failed for state %{public}d.", state_);

    uint32_t ret = DoDecode(index, context);
    if (ret == Media::SUCCESS) {
        IMAGE_LOGD("[Decode] success.");
        state_ = SvgDecodingState::IMAGE_DECODED;
    } else {
        IMAGE_LOGE("[Decode] fail, ret=%{public}u", ret);
        state_ = SvgDecodingState::IMAGE_ERROR;
    }

    IMAGE_LOGD("[Decode] OUT ret=%{public}u", ret);
    return ret;
}

uint32_t SvgDecoder::PromoteIncrementalDecode(uint32_t index, ProgDecodeContext &context)
{
    // currently not support increment decode
    return ERR_IMAGE_DATA_UNSUPPORT;
}

// need decode all frame to get total number.
uint32_t SvgDecoder::GetTopLevelImageNum(uint32_t &num)
{
    num = SVG_IMAGE_NUM;
    return Media::SUCCESS;
}

// return background size but not specific frame size, cause of frame drawing on background.
uint32_t SvgDecoder::GetImageSize(uint32_t index, Size &size)
{
    bool cond = (index >= SVG_IMAGE_NUM);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERR_IMAGE_INVALID_PARAMETER,
        "[GetImageSize] decode image index[%{public}u], out of range[%{public}u].", index, SVG_IMAGE_NUM);

    IMAGE_LOGD("[GetImageSize] IN index=%{public}u", index);

    cond = (state_ < SvgDecodingState::SOURCE_INITED);
    CHECK_ERROR_RETURN_RET_LOG(cond, ERR_MEDIA_INVALID_OPERATION,
        "[GetImageSize] get image size failed for state %{public}d.", state_);

    if (state_ >= SvgDecodingState::BASE_INFO_PARSED) {
        DoGetImageSize(index, size);
        IMAGE_LOGD("[GetImageSize] OUT size=(%{public}u, %{public}u)", size.width, size.height);
        return Media::SUCCESS;
    }

    // only state SvgDecodingState::SOURCE_INITED and SvgDecodingState::BASE_INFO_PARSING can go here.
    uint32_t ret = DoDecodeHeader();
    if (ret != Media::SUCCESS) {
        IMAGE_LOGE("[GetImageSize] decode header error on get image size, ret:%{public}u.", ret);
        state_ = SvgDecodingState::BASE_INFO_PARSING;
        return ret;
    }

    ret = DoGetImageSize(index, size);
    if (ret != Media::SUCCESS) {
        IMAGE_LOGE("[GetImageSize] do get image size failed, ret:%{public}u.", ret);
        state_ = SvgDecodingState::BASE_INFO_PARSING;
        return ret;
    }

    state_ = SvgDecodingState::BASE_INFO_PARSED;

    IMAGE_LOGD("[GetImageSize] OUT size=(%{public}u, %{public}u)", size.width, size.height);
    return Media::SUCCESS;
}

bool SvgDecoder::AllocBuffer(DecodeContext &context)
{
    IMAGE_LOGD("[AllocBuffer] IN");

    bool cond = (svgDom_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[AllocBuffer] DOM is null.");

    bool ret = true;
    if (context.pixelsBuffer.buffer == nullptr) {
        auto svgSize = svgDom_->containerSize();
        CHECK_ERROR_RETURN_RET_LOG(svgSize.isEmpty(), false, "[AllocBuffer] size is empty.");
        uint32_t width = Float2UInt32(svgSize.width());
        uint32_t height = Float2UInt32(svgSize.height());
        uint64_t byteCount = static_cast<uint64_t>(width) * height * SVG_BYTES_PER_PIXEL;
        if (context.allocatorType == Media::AllocatorType::SHARE_MEM_ALLOC) {
            ret = AllocShareBuffer(context, byteCount);
        } else if (context.allocatorType == Media::AllocatorType::DMA_ALLOC) {
            ret = AllocDmaBuffer(context, byteCount, svgSize);
        } else {
            ret = AllocHeapBuffer(context, byteCount);
        }
    } else if (context.pixelsBuffer.bufferSize != 0) {
        // a caller provided buffer may be smaller than the rendered SVG; check it before
        // installPixels() renders a full frame into it
        auto svgSize = svgDom_->containerSize();
        uint64_t byteCount = static_cast<uint64_t>(Float2UInt32(svgSize.width())) *
            Float2UInt32(svgSize.height()) * SVG_BYTES_PER_PIXEL;
        bool overflow = (byteCount == 0) || (byteCount > static_cast<uint64_t>(context.pixelsBuffer.bufferSize));
        CHECK_ERROR_RETURN_RET_LOG(overflow, false,
            "[AllocBuffer] provided buffer is too small, bufferSize:%{public}u, need:%{public}llu.",
            context.pixelsBuffer.bufferSize, static_cast<unsigned long long>(byteCount));
    }

    IMAGE_LOGD("[AllocBuffer] OUT ret=%{public}d", ret);
    return ret;
}

bool SvgDecoder::BuildStream()
{
    IMAGE_LOGD("[BuildStream] IN");

    bool cond = (inputStreamPtr_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[BuildStream] Stream is null.");

    auto length = inputStreamPtr_->GetStreamSize();
    cond = length > MAX_STREAM_SIZE;
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[BuildStream] Stream size %{public}zu exceeds max limit.", length);
    if (inputStreamPtr_->GetStreamType() == ImagePlugin::BUFFER_SOURCE_TYPE) {
        svgStream_ = std::make_unique<SkMemoryStream>(inputStreamPtr_->GetDataPtr(), length);
    } else {
        std::unique_ptr<uint8_t[]> data(new (std::nothrow) uint8_t[length]());
        CHECK_ERROR_RETURN_RET_LOG(data == nullptr, false, "[BuildStream] alloc stream data failed.");
        uint32_t readSize = 0;
        if (!inputStreamPtr_->Read(length, data.get(), length, readSize)) {
            IMAGE_LOGE("[BuildStream] read failed.");
            return false;
        }
        // Release the previous stream first, it may still reference the buffer held by streamData_.
        svgStream_ = nullptr;
        streamData_ = std::move(data);
        // copyData = false, the buffer is owned by streamData_ which outlives svgStream_.
        svgStream_ = std::make_unique<SkMemoryStream>(streamData_.get(), length, false);
    }

    IMAGE_LOGD("[BuildStream] OUT");
    return true;
}

static void SetSVGColor(SkSVGNode* node, const std::string &color, const std::string &colorAttr)
{
    CHECK_ERROR_RETURN(node == nullptr);
    std::vector<SkSVGNode*> pendingNodes {node};
    while (!pendingNodes.empty()) {
        SkSVGNode* current = pendingNodes.back();
        pendingNodes.pop_back();
        if (current == nullptr) {
            continue;
        }
        IMAGE_LOGD("[SetSVGColor] node tag %{public}d %{public}s %{public}s.",
            current->tag(), color.c_str(), colorAttr.c_str());
        current->setAttribute(colorAttr.c_str(), color.c_str());
        for (const auto& childNode : current->getChild()) {
            pendingNodes.push_back(childNode.get());
        }
    }
}

static void SetSVGColor(SkSVGNode* node, uint32_t color, std::string colorAttr)
{
    std::stringstream stream;
    stream.fill('0');
    stream.width(SVG_COLOR_ATTR_WIDTH);
    stream << std::hex << (color & SVG_COLOR_MASK);
    std::string newValue(stream.str());
    SetSVGColor(node, "#" + newValue, colorAttr);
}

bool SvgDecoder::BuildDom()
{
    IMAGE_LOGD("[BuildDom] IN");

    bool cond = (svgStream_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[BuildDom] Stream is null.");

    if (svgResourceLimitLevel_ > SVG_RESOURCE_LIMIT_NONE) {
        IMAGE_LOGI("[BuildDom] IN svgResourceLimitLevel_:%{public}d", static_cast<int>(svgResourceLimitLevel_));
        SkSVGResourceLimits limit = ConvertLevelToSkResourceLimits(svgResourceLimitLevel_);
        svgDom_ = SkSVGDOM::MakeFromStreamWithLimits(*(svgStream_.get()), limit);
    } else {
        svgDom_ = SkSVGDOM::MakeFromStream(*(svgStream_.get()));
    }
    cond = (svgDom_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[BuildDom] DOM is null.");

    svgSize_ = svgDom_->containerSize();
    cond = svgSize_.isEmpty();
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[BuildDom] size is empty.");

    uint32_t widthVal = Float2UInt32(svgSize_.width());
    uint32_t heightVal = Float2UInt32(svgSize_.height());
    cond = (widthVal > static_cast<uint32_t>(INT32_MAX) || heightVal > static_cast<uint32_t>(INT32_MAX));
    CHECK_ERROR_RETURN_RET_LOG(cond, false, "[BuildDom] size overflow: (%{public}u, %{public}u)", widthVal, heightVal);

    IMAGE_LOGD("[BuildDom] OUT size=(%{public}u, %{public}u)", widthVal, heightVal);
    return true;
}

uint32_t SvgDecoder::DoDecodeHeader()
{
    IMAGE_LOGD("[DoDecodeHeader] IN");
    bool cond = BuildStream();
    CHECK_ERROR_RETURN_RET_LOG(!cond, Media::ERR_IMAGE_TOO_LARGE, "[DoDecodeHeader] Build Stream failed");

    cond = BuildDom();
    CHECK_ERROR_RETURN_RET_LOG(!cond, Media::ERR_IMAGE_DATA_UNSUPPORT, "[DoDecodeHeader] Build DOM failed");

    IMAGE_LOGD("[DoDecodeHeader] OUT");
    return Media::SUCCESS;
}

bool IsSrcRectContainsDistRect(const OHOS::Media::Rect &srcRect, const OHOS::Media::Rect &distRect)
{
    bool cond = (srcRect.left < 0 || srcRect.top < 0 || srcRect.width <= 0 || srcRect.height <= 0);
    CHECK_ERROR_RETURN_RET(cond, false);
    cond = (distRect.left < 0 || distRect.top < 0 || distRect.width <= 0 || distRect.height <= 0);
    CHECK_ERROR_RETURN_RET(cond, false);
    return srcRect.left <= distRect.left && srcRect.top <= distRect.top &&
        static_cast<int64_t>(srcRect.left) + srcRect.width >= static_cast<int64_t>(distRect.left) + distRect.width &&
        static_cast<int64_t>(srcRect.top) + srcRect.height >= static_cast<int64_t>(distRect.top) + distRect.height;
}

bool CheckCropRectValid(const PixelDecodeOptions &opts, const SkSize &svgSize)
{
    OHOS::Media::Rect srcRect = {0, 0, 0, 0};
    if (opts.cropAndScaleStrategy == CropAndScaleStrategy::DEFAULT) {
        return true;
    }
    srcRect.width = svgSize.width();
    srcRect.height = svgSize.height();
    if (opts.cropAndScaleStrategy == CropAndScaleStrategy::SCALE_FIRST &&
        (opts.desiredSize.width != 0 || opts.desiredSize.height != 0)) {
        srcRect.width = opts.desiredSize.width;
        srcRect.height = opts.desiredSize.height;
    }
    return IsSrcRectContainsDistRect(srcRect, opts.CropRect);
}

uint32_t SvgDecoder::DoSetDecodeOptions(uint32_t index, const PixelDecodeOptions &opts, PlImageInfo &info)
{
    IMAGE_LOGD("[DoSetDecodeOptions] IN index=%{public}u", index);
    bool cond = (svgDom_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR, "[DoSetDecodeOptions] DOM is null.");

    opts_ = opts;

    auto svgSize = svgDom_->containerSize();
    cond = (svgSize.isEmpty());
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR, "[DoSetDecodeOptions] size is empty.");
    cond = (CheckCropRectValid(opts_, svgSize));
    CHECK_INFO_RETURN_RET_LOG(!cond, ERR_MEDIA_INVALID_OPERATION, "crop rect is invalid.");

    float scaleFitDesired = 1.0;
    if (opts_.desiredSize.width && opts_.desiredSize.height &&
        opts.cropAndScaleStrategy == CropAndScaleStrategy::DEFAULT) {
        scaleFitDesired = std::min(static_cast<float>(opts_.desiredSize.width) / svgSize.width(),
            static_cast<float>(opts_.desiredSize.height) / svgSize.height());
    }

    if (opts_.plSVGResize.isValidPercentage) {
        svgDom_->setResizePercentage(opts_.plSVGResize.resizePercentage * scaleFitDesired);
    } else {
        svgDom_->setResizePercentage(DEFAULT_RESIZE_PERCENTAGE * scaleFitDesired);
    }

    uint32_t desiredWidth = Float2UInt32(svgDom_->containerSize().width());
    uint32_t desiredHeight = Float2UInt32(svgDom_->containerSize().height());
    cond = (desiredWidth > static_cast<uint32_t>(INT32_MAX) || desiredHeight > static_cast<uint32_t>(INT32_MAX));
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR,
        "[DoSetDecodeOptions] size overflow: (%{public}u, %{public}u)", desiredWidth, desiredHeight);
    opts_.desiredSize.width = static_cast<int32_t>(desiredWidth);
    opts_.desiredSize.height = static_cast<int32_t>(desiredHeight);

    info.size.width = opts_.desiredSize.width;
    info.size.height = opts_.desiredSize.height;
    info.pixelFormat = PixelFormat::RGBA_8888;
    info.colorSpace = ColorSpace::UNKNOWN;
    info.alphaType = AlphaType::IMAGE_ALPHA_TYPE_PREMUL;

    IMAGE_LOGD("[DoSetDecodeOptions] OUT pixelFormat=%{public}d, alphaType=%{public}d, "
        "colorSpace=%{public}d, size=(%{public}u, %{public}u)",
        static_cast<int32_t>(info.pixelFormat), static_cast<int32_t>(info.alphaType),
        static_cast<int32_t>(info.colorSpace), info.size.width, info.size.height);
    return Media::SUCCESS;
}

uint32_t SvgDecoder::DoGetImageSize(uint32_t index, Size &size)
{
    IMAGE_LOGD("[DoGetImageSize] IN index=%{public}u", index);
    bool cond = (svgDom_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR, "[DoGetImageSize] DOM is null.");

    auto svgSize = svgDom_->containerSize();
    cond = (svgSize.isEmpty());
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR, "[DoGetImageSize] size is empty.");

    uint32_t widthVal = Float2UInt32(svgSize.width());
    uint32_t heightVal = Float2UInt32(svgSize.height());
    cond = (widthVal > static_cast<uint32_t>(INT32_MAX) || heightVal > static_cast<uint32_t>(INT32_MAX));
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR,
        "[DoGetImageSize] size overflow: (%{public}u, %{public}u)", widthVal, heightVal);
    size.width = static_cast<int32_t>(widthVal);
    size.height = static_cast<int32_t>(heightVal);

    IMAGE_LOGD("[DoGetImageSize] OUT size=(%{public}u, %{public}u)", size.width, size.height);
    return Media::SUCCESS;
}

uint32_t SvgDecoder::DoDecode(uint32_t index, DecodeContext &context)
{
    IMAGE_LOGD("[DoDecode] IN index=%{public}u", index);

    bool cond = (svgDom_ == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR, "[DoDecode] DOM is null.");

    if (opts_.plFillColor.isValidColor) {
        SetSVGColor(svgDom_->getRoot(), opts_.plFillColor.color, SVG_FILL_COLOR_ATTR);
    }

    if (opts_.plStrokeColor.isValidColor) {
        SetSVGColor(svgDom_->getRoot(), opts_.plStrokeColor.color, SVG_STROKE_COLOR_ATTR);
    }

    cond = AllocBuffer(context);
    CHECK_ERROR_RETURN_RET_LOG(!cond, Media::ERR_IMAGE_MALLOC_ABNORMAL, "[DoDecode] alloc buffer failed.");

    auto imageInfo = MakeImageInfo(opts_);
    auto rowBytes = static_cast<size_t>(opts_.desiredSize.width) * SVG_BYTES_PER_PIXEL;
    auto pixels = context.pixelsBuffer.buffer;

    SkBitmap bitmap;
    cond = bitmap.installPixels(imageInfo, pixels, rowBytes);
    CHECK_ERROR_RETURN_RET_LOG(!cond, Media::ERROR, "[DoDecode] bitmap install pixels failed.");

    auto canvas = SkCanvas::MakeRasterDirect(imageInfo, bitmap.getPixels(), bitmap.rowBytes());
    cond = (canvas == nullptr);
    CHECK_ERROR_RETURN_RET_LOG(cond, Media::ERROR, "[DoDecode] make canvas failed.");

    canvas->clear(SK_ColorTRANSPARENT);
    if (svgResourceLimitLevel_ > SVG_RESOURCE_LIMIT_NONE) {
        IMAGE_LOGI("[DoDecode] IN svgResourceLimitLevel_:%{public}d", static_cast<int>(svgResourceLimitLevel_));
        if (!svgDom_->renderWithLimits(canvas.get())) {
            IMAGE_LOGE("[DoDecode] renderWithLimits failed");
            return Media::ERROR;
        }
    } else {
        svgDom_->render(canvas.get());
    }

    bool result = canvas->readPixels(imageInfo, pixels, rowBytes, 0, 0);
    CHECK_ERROR_RETURN_RET_LOG(!result, Media::ERROR, "[DoDecode] read pixels failed.");

    IMAGE_LOGD("[DoDecode] OUT");
    ImageUtils::FlushContextSurfaceBuffer(context);
    return Media::SUCCESS;
}
} // namespace ImagePlugin
} // namespace OHOS