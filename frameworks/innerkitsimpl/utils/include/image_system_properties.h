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
#ifndef FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_IMAGE_SYSTEM_PROPERTIES_H
#define FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_IMAGE_SYSTEM_PROPERTIES_H

#include <cstdint>

namespace OHOS {
namespace Media {
class ImageSystemProperties {
public:
    static bool GetSkiaEnabled();
    static bool GetSurfaceBufferEnabled();
    static bool GetDmaEnabled();
    static bool GetDecodeDmaEnabled();
    static bool GetPurgeablePixelMapEnabled();
    // 进程内 purgeable 文件重建可同时持有的 fd 上限，0 表示关闭文件重建、全部使用内存快照。
    static uint32_t GetPurgeableFileBackingLimit();
    static bool GetAstcEnabled();
    static bool GetAntiAliasingEnabled();
    static bool GetDumpImageEnabled();
    static bool GetDumpPictureEnabled();
    static bool GetHardWareDecodeEnabled();
    static bool GetHardWareEncodeEnabled();
    static bool GetDumpHdrEnabled();
    static bool GetHeifHardwareDecodeEnabled();
    static bool GetAstcHardWareEncodeEnabled();
    static bool GetSLRParallelEnabled();
    static bool GetSutEncodeEnabled();
    static bool GetMediaLibraryAstcEnabled();
    static bool GetGenThumbWithGpu();
    static bool GetSLRLaplacianEnabled();
    static bool GetNoPaddingEnabled();
    static bool GetDefaultDmaNoPaddingEnabled();
    static bool GetPngSampleDecodeEnabled();
    static bool UseGPUScalingCapabilities();
    static bool IsImageSubSample();
    static bool GetDecodeDfxDataEnabled();
    static bool GetEncodeDfxDataEnabled();
    static bool IsSystemApp();
    static bool IsSystemAppOrNativeSA();
    static void SetIsSystemAppForTest(bool isSystemApp);
private:
    ImageSystemProperties() = default;
};
} // namespace Media
} // namespace OHOS
#endif // FRAMEWORKS_INNERKITSIMPL_UTILS_INCLUDE_IMAGE_SYSTEM_PROPERTIES_H
