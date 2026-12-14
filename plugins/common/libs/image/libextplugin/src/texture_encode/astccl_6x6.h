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

#ifndef PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_SRC_TEXTURE_ENCODE_ASTCCL_6X6_H
#define PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_SRC_TEXTURE_ENCODE_ASTCCL_6X6_H

#include <cstddef>

namespace OHOS {
namespace ImagePlugin {
namespace AstcEncBasedCl {

// OpenCL source of the 6x6 ASTC encoder. Declared as an array so the array
// itself is the symbol; the companion length avoids a strlen() on this large
// string at every program build.
extern const char ASTCCL_6X6_SRC[];
extern const size_t ASTCCL_6X6_SRC_LENGTH;

} // namespace AstcEncBasedCl
} // namespace ImagePlugin
} // namespace OHOS

#endif // PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_SRC_TEXTURE_ENCODE_ASTCCL_6X6_H
