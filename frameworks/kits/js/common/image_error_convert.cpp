/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "image_error_convert.h"

#include "image_common.h"
#include "media_errors.h"

namespace OHOS {
namespace Media {
std::string ImageErrorConvert::GetPurgeableErrorMessage(int32_t errorCode)
{
    switch (errorCode) {
        case ERR_IMAGE_PIXELMAP_RELEASED:
            return "PixelMap has been released.";
        case ERR_IMAGE_PIXELMAP_CROSS_THREAD:
            return "PixelMap has been passed to another thread.";
        case ERR_IMAGE_PIXELMAP_NAPI_FAILED:
            return "PixelMap NAPI operation failed.";
        case ERR_IMAGE_INVALID_PARAM:
            return "Invalid parameter.";
        case ERR_MEDIA_UNSUPPORT_OPERATION:
            return "Unsupported operation, e.g. on cross-platform.";
        case ERR_IMAGE_PURGEABLE_PIN_FAILED:
            return "Failed to pin purgeable PixelMap memory.";
        case ERR_IMAGE_PURGEABLE_UNPIN_FAILED:
            return "Failed to unpin purgeable PixelMap memory.";
        case ERR_IMAGE_PURGEABLE_QUERY_FAILED:
            return "Failed to query the purgeable association status of the PixelMap.";
        default:
            return {};
    }
}

int32_t ImageErrorConvert::GetAnimationEncoderErrorCode(uint32_t innerErrorCode)
{
    switch (innerErrorCode) {
        case SUCCESS:
            return static_cast<int32_t>(IMAGE_SUCCESS);
        case IMAGE_PERMISSIONS_FAILED:
            return static_cast<int32_t>(IMAGE_PERMISSIONS_FAILED);
        case ERR_IMAGE_INVALID_PARAMETER:
            return static_cast<int32_t>(IMAGE_PACKER_INVALID_PARAMETER);
        case static_cast<uint32_t>(ERR_MEDIA_INVALID_OPERATION):
            return static_cast<int32_t>(IMAGE_PACKER_INVALID_STATE);
        case ERR_IMAGE_MISMATCHED_FORMAT:
            return static_cast<int32_t>(IMAGE_PACKER_UNSUPPORTED_ANIMATION_FORMAT);
        case ERR_IMAGE_ANIMATION_FRAME_LIMIT_EXCEEDED:
            return static_cast<int32_t>(IMAGE_PACKER_ANIMATION_FRAME_COUNT_EXCEEDED);
        case ERR_IMAGE_TOO_LARGE:
            return static_cast<int32_t>(IMAGE_PACKER_INVALID_PARAMETER);
        case IMAGE_RESULT_SAVE_DATA_TO_FILE_FAILED:
            return static_cast<int32_t>(IMAGE_PACKER_WRITE_FAILED);
        case ERR_IMAGE_MALLOC_ABNORMAL:
        case IMAGE_COPY_FAILED:
        case ERR_IMAGE_COLOR_CONVERT:
        case ERR_IMAGE_ENCODE_FAILED:
        default:
            return static_cast<int32_t>(IMAGE_ENCODE_FAILED);
    }
}

std::string ImageErrorConvert::GetAnimationEncoderErrorMessage(int32_t errorCode)
{
    switch (errorCode) {
        case static_cast<int32_t>(IMAGE_PERMISSIONS_FAILED):
            return "This interface can be called only by system apps.";
        case static_cast<int32_t>(IMAGE_PACKER_INVALID_PARAMETER):
            return "Invalid parameter.";
        case static_cast<int32_t>(IMAGE_PACKER_INVALID_STATE):
            return "Invalid animation encoder state.";
        case static_cast<int32_t>(IMAGE_PACKER_UNSUPPORTED_ANIMATION_FORMAT):
            return "Unsupported animation format.";
        case static_cast<int32_t>(IMAGE_PACKER_ANIMATION_FRAME_COUNT_EXCEEDED):
            return "The number of animation frames exceeds the upper limit.";
        case static_cast<int32_t>(IMAGE_PACKER_WRITE_FAILED):
            return "Failed to write the animation data to the file descriptor.";
        case static_cast<int32_t>(IMAGE_ENCODE_FAILED):
        default:
            return "Failed to encode the animation.";
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::CreatePictureAtIndexMakeErrMsg(uint32_t errorCode)
{
    switch (errorCode) {
        case ERR_IMAGE_SOURCE_DATA:
        case ERR_IMAGE_SOURCE_DATA_INCOMPLETE:
        case ERR_IMAGE_GET_DATA_ABNORMAL:
        case ERR_IMAGE_DATA_ABNORMAL:
            return std::make_pair<int32_t, std::string>(IMAGE_BAD_SOURCE, "Bad image source.");
        case ERR_IMAGE_MISMATCHED_FORMAT:
        case ERR_IMAGE_UNKNOWN_FORMAT:
        case ERR_IMAGE_DECODE_HEAD_ABNORMAL:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE, "Unsupported mimetype.");
        case ERR_IMAGE_TOO_LARGE:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_TOO_LARGE, "Image too large.");
        case ERR_IMAGE_INVALID_PARAMETER:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_OPTIONS, "Unsupported options.");
        default:
            return std::make_pair<int32_t, std::string>(IMAGE_DECODE_FAILED, "Decode failed.");
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::ModifyImagePropertiesEnhancedMakeErrMsg(uint32_t errorCode,
    std::string &exMessage)
{
    switch (errorCode) {
        case ERR_MEDIA_VALUE_INVALID:
        case ERR_IMAGE_DECODE_EXIF_UNSUPPORT:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_METADATA,
                "Unsupported metadata." + exMessage);
        case ERR_IMAGE_SOURCE_DATA:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE,
                "Unsupported MIME type or inaccessible image source.");
        case ERR_MEDIA_WRITE_PARCEL_FAIL:
        default:
            return std::make_pair(ERR_IMAGE_WRITE_PROPERTY_FAILED,
                "Failed to write image properties to the file.");
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::ModifyImagePropertyArrayMakeErrMsg(uint32_t errorCode,
    std::string exMessage)
{
    switch (errorCode) {
        case ERR_IMAGE_INVALID_PARAMETER:
        case ERR_MEDIA_VALUE_INVALID:
        case ERR_MEDIA_NULL_POINTER:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_INVALID_PARAMETER,
                "Invalid parameter.");
        case ERR_IMAGE_SOURCE_DATA:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE,
                "unsupported mime type.");
        case ERR_MEDIA_WRITE_PARCEL_FAIL:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE,
                "Failed to write EXIF data to the file. The file may be read-only or inaccessible.");
        case ERR_IMAGE_DECODE_EXIF_UNSUPPORT:
        default:
            return std::make_pair(IMAGE_SOURCE_UNSUPPORTED_METADATA,
                "unsupported metadata."  + exMessage);
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::CreateThumbnailMakeErrMsg(uint32_t errorCode)
{
    switch (errorCode) {
        case ERR_IMAGE_MISMATCHED_FORMAT:
        case ERR_IMAGE_UNKNOWN_FORMAT:
        case ERR_IMAGE_DECODE_HEAD_ABNORMAL:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE, "Unsupported mimetype.");
        case ERR_IMAGE_TOO_LARGE:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_TOO_LARGE, "Image too large.");
        case ERR_IMAGE_INVALID_PARAMETER:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_INVALID_PARAMETER, "Invalid parameter.");
        case ERR_NOT_CARRY_THUMBNAIL:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_NOT_CARRY_THUMBNAIL,
                "Image does not carry thumbnail!");
        case ERR_GENERATE_THUMBNAIL_FAILED:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_GENERATE_THUMBNAIL_FAILED,
                "Generate thumbnail failed!");
        default:
            return std::make_pair<int32_t, std::string>(IMAGE_DECODE_FAILED, "Decode failed.");
    }
}

std::string ImageErrorConvert::WriteXMPMetadataMakeMsg(uint32_t errorCode)
{
    switch (errorCode) {
        case ERR_MEDIA_INVALID_OPERATION:
            return "Invalid operation. Maybe file source does not support writing or XMP serialization failed.";
        case ERR_XMP_INVALID_FILE:
            return "Invalid file. Maybe file status is invalid.";
        case ERR_XMP_SDK_EXCEPTION:
        default:
            return "XMP underlying processing exception.";
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::XMPMetadataCommonMakeErrMsg(uint32_t errorCode)
{
    switch (errorCode) {
        case ERR_XMP_NAMESPACE_NOT_REGISTERED:
            return std::make_pair(IMAGE_INVALID_PARAMETER, "Invalid parameter. Namespace prefix not registered.");
        case ERR_XMP_PARENT_NOT_FOUND:
            return std::make_pair(IMAGE_INVALID_PARAMETER, "Invalid parameter. Parent node does not exist.");
        case ERR_XMP_TAG_NOT_FOUND:
            return std::make_pair(IMAGE_INVALID_PARAMETER, "Invalid parameter. Target tag does not exist.");
        case ERR_XMP_DECODE_FAILED:
        case ERR_XMP_SDK_EXCEPTION:
            return std::make_pair(IMAGE_INVALID_PARAMETER,
                "XMP underlying processing exception, possibly caused by invalid input parameter(s).");
        case ERR_IMAGE_INVALID_PARAMETER:
        case COMMON_ERR_INVALID_PARAMETER:
        case ERR_MEDIA_NULL_POINTER:
        default:
            return std::make_pair(IMAGE_INVALID_PARAMETER, "Invalid parameter.");
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::XMPMetadataGetBlobMakeErrMsg(uint32_t errorCode)
{
    switch (errorCode) {
        case ERR_MEDIA_NULL_POINTER:
        case ERR_XMP_DECODE_FAILED:
        case ERR_XMP_SDK_EXCEPTION:
            return std::make_pair(IMAGE_ALLOC_FAILED, "XMP underlying processing exception.");
        case ERR_MEMORY_COPY_FAILED:
            return std::make_pair(IMAGE_COPY_FAILED, "Memory copy failed.");
        case ERR_MEDIA_MALLOC_FAILED:
        default:
            return std::make_pair(IMAGE_ALLOC_FAILED, "Memory alloc failed.");
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::CreateImageRawDataMakeErrMsg(uint32_t errorCode)
{
    switch (errorCode) {
        case ERR_IMAGE_MISMATCHED_FORMAT:
            return std::make_pair<int32_t, std::string>(IMAGE_SOURCE_UNSUPPORTED_MIMETYPE, "Unsupported mimetype.");
        case ERR_IMAGE_GET_DATA_ABNORMAL:
        case ERR_IMAGE_DATA_UNSUPPORT:
            return std::make_pair<int32_t, std::string>(IMAGE_BAD_SOURCE, "Bad image source.");
        default:
            return std::make_pair<int32_t, std::string>(IMAGE_BAD_SOURCE, "Bad image source.");
    }
}

std::pair<int32_t, std::string> ImageErrorConvert::SetMemoryNameMakeErrMsg(uint32_t errorCode)
{
    switch (errorCode) {
        case COMMON_ERR_INVALID_PARAMETER:
            return std::make_pair<int32_t, std::string>(
                static_cast<int32_t>(IMAGE_RECEIVER_INVALID_PARAMETER), "Invalid memory name.");
        default:
            return std::make_pair<int32_t, std::string>(IMAGE_RECEIVER_INVALID_PARAMETER, "Memory format not support.");
    }
}
}  // namespace Media
}  // namespace OHOS
