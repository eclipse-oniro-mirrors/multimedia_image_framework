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

#ifndef FRAMEWORKS_KITS_TAIHE_INCLUDE_IMAGE_TAIHE_UTILS_H
#define FRAMEWORKS_KITS_TAIHE_INCLUDE_IMAGE_TAIHE_UTILS_H

#include "image_source.h"
#include "image_type.h"
#include "image_system_properties.h"
#include "message_parcel.h"
#include "ohos.multimedia.image.image.proj.hpp"
#include "ohos.multimedia.image.image.impl.hpp"
#include "taihe/runtime.hpp"

namespace ANI::Image {
using namespace taihe;
using namespace ohos::multimedia::image::image;

struct AniObjectInfo {
    ani_class objectClass = ani_class {};
    ani_method objectCtor = ani_method {};
    bool inited = false;
};

class ImageTaiheUtils {
public:
    static void HicheckerReport();
    static void ThrowExceptionError(const std::string &errMsg);
    // Set withWhat to true to prepend the standardized What phrase of errCode to errMsg.
    static void ThrowExceptionError(const int32_t errCode, const std::string &errMsg, bool withWhat = false);
    struct ImagePropertyOptions {
        uint32_t index = 0;
        std::string defaultValueStr;
    };

    // ANI helpers
    static bool GetPropertyInt(ani_env *env, ani_object obj, const std::string &name, int32_t &value);
    static bool GetPropertyLong(ani_env *env, ani_object obj, const std::string &name, int64_t &value);
    static bool GetPropertyDouble(ani_env *env, ani_object obj, const std::string &name, double &value);
    static ani_object ToBusinessError(ani_env *env, int32_t code, const std::string &message);
    static uintptr_t GetUndefinedPtr(ani_env *env);

    // Taihe helpers
    static const std::set<OHOS::Media::AuxiliaryPictureType> &GetTaiheSupportedAuxTypes();
    static const std::set<OHOS::Media::AuxiliaryPictureType> &GetTaiheSupportedAuxTypesForPicture();
    static std::vector<std::string> GetArrayString(const array<string> &src);

    static ImageInfo ToTaiheImageInfo(const OHOS::Media::ImageInfo &src, bool isHdr);
    static array<string> ToTaiheArrayString(const std::vector<std::string> &src);
    // move = true builds the array with taihe::move_data, which does NOT take ownership of src: the
    // caller must keep src alive until the returned array is no longer used. Use the default (false,
    // taihe::copy_data) unless the ownership semantics have been confirmed with the taihe runtime.
    static array<uint8_t> CreateTaiheArrayBuffer(uint8_t* src, size_t srcLen, bool move = false);

    // Parse parameters helpers
    static OHOS::Media::SourceOptions ParseSourceOptions(SourceOptions const& options);
    static OHOS::MessageParcel* UnwrapMessageParcel(uintptr_t sequence);

    template <typename EnumType, typename ValueType>
    static bool GetEnumKeyByValue(ValueType value, typename EnumType::key_t &key);

    template <typename T>
    static bool IsValidPtr(T data);
private:
    static AniObjectInfo businessErrorInfo_;
};
} // namespace ANI::Image

#endif // FRAMEWORKS_KITS_TAIHE_INCLUDE_IMAGE_TAIHE_UTILS_H