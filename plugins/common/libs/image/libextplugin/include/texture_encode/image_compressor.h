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

#ifndef PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_TEXTURE_ENCODE_IMAGE_COMPRESSOR_H
#define PLUGINS_COMMON_LIBS_IMAGE_LIBEXTPLUGIN_INCLUDE_TEXTURE_ENCODE_IMAGE_COMPRESSOR_H

#include <cstdint>
#include <mutex>

#ifndef USE_OPENCL_WRAPPER
#define USE_OPENCL_WRAPPER
#endif
#include "CL/cl_ext.h"
#include "opencl_wrapper.h"

namespace OHOS {
namespace ImagePlugin {
namespace AstcEncBasedCl {

#define CL_ASTC_SHARE_LIB_API

extern std::mutex checkClBinPathMutex;

enum CL_ASTC_STATUS {
    CL_ASTC_ENC_SUCCESS = 0,
    CL_ASTC_ENC_FAILED
};

struct ClAstcImageOption {
    uint8_t *data = nullptr;
    int32_t stride = 0;
    int32_t width = 0;
    int32_t height = 0;
};

struct ClAstcObjEnc {
    uint32_t *blockErrs_ = nullptr;
    size_t astcSize = 0;
    cl_mem inputImage = nullptr;
    cl_mem astcResult = nullptr;
    cl_mem errBuffer = nullptr;
};

struct ClAstcHandle {
    cl_device_id deviceID = 0;
    cl_context context = nullptr;
    cl_command_queue queue = nullptr;
    cl_kernel kernel = nullptr;
    ClAstcObjEnc encObj;
    int blockDim = 4;
};

/**
 * Legacy overload kept for ABI compatibility. It only supports 4x4 blocks;
 * use the blockDim overload for 6x6.
 */
CL_ASTC_SHARE_LIB_API CL_ASTC_STATUS AstcClCreate(ClAstcHandle **handle, const std::string &clBinPath);

/**
 * Creates an ASTC OpenCL encoder handle.
 *
 * blockDim must be 4 or 6, and selects the matching ASTC block kernel.
 * When handle is non-null, the output handle is set to nullptr on failure.
 */
CL_ASTC_SHARE_LIB_API CL_ASTC_STATUS AstcClCreate(ClAstcHandle **handle, const std::string &clBinPath,
    int32_t blockDim);

CL_ASTC_SHARE_LIB_API CL_ASTC_STATUS AstcClFillImage(ClAstcImageOption *imageIn, uint8_t *data,
    int32_t stride, int32_t width, int32_t height);

/**
 * Legacy overload kept for ABI compatibility. It does not take an output
 * capacity and therefore cannot validate the destination buffer size.
 */
CL_ASTC_SHARE_LIB_API CL_ASTC_STATUS AstcClEncImage(ClAstcHandle *handle, const ClAstcImageOption *imageIn,
    uint8_t *buffer);

/**
 * Encodes one image into buffer. bufferCapacity must be at least the ASTC
 * header size plus the ASTC block data size for the selected block dimension.
 */
CL_ASTC_SHARE_LIB_API CL_ASTC_STATUS AstcClEncImage(ClAstcHandle *handle, const ClAstcImageOption *imageIn,
    uint8_t *buffer, size_t bufferCapacity);

/**
 * Closes an ASTC OpenCL encoder handle.
 *
 * Ownership of a non-null handle is consumed regardless of the return value. The handle storage is always freed,
 * and the caller must not retry AstcClClose or access the handle after this call.
 */
CL_ASTC_SHARE_LIB_API CL_ASTC_STATUS AstcClClose(ClAstcHandle *handle);
}
}
}
#endif