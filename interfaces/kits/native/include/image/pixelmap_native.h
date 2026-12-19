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

/**
 * @addtogroup image
 * @{
 *
 * @brief Provides APIs for obtaining pixel map data and information.
 *
 * @Syscap SystemCapability.Multimedia.Image.Core
 * @since 12
 */

/**
 * @file pixelmap_native.h
 *
 * @brief Declares the APIs that can access a pixel map.
 *
 * @library libpixelmap.so
 * @Syscap SystemCapability.Multimedia.Image.Core
 * @since 12
 */

#ifndef INTERFACES_KITS_NATIVE_INCLUDE_IMAGE_PIXELMAP_NATIVE_H
#define INTERFACES_KITS_NATIVE_INCLUDE_IMAGE_PIXELMAP_NATIVE_H
#include "image_common.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Define a Pixelmap struct type, used for pixelmap pointer controls.
 *
 * @since 12
 */
struct OH_PixelmapNative;
typedef struct OH_PixelmapNative OH_PixelmapNative;

/**
 * @brief Define a native buffer type, used for retrieving a native buffer.
 *
 * @since 12
 */
struct OH_NativeBuffer;
typedef struct OH_NativeBuffer OH_NativeBuffer;

/**
 * @brief Define a native ColorSpaceManager type, used for retrieving a native ColorSpaceManager.
 *
 * @since 13
 */
typedef struct OH_NativeColorSpaceManager OH_NativeColorSpaceManager;

/**
 * @brief Define a pixelmap alpha type.
 *
 * @since 12
 */
typedef enum {
    /*
    * Unknown format
    */
    PIXELMAP_ALPHA_TYPE_UNKNOWN = 0,
     /*
    * Opaque format
    */
    PIXELMAP_ALPHA_TYPE_OPAQUE = 1,
     /*
    * Premultiplied format
    */
    PIXELMAP_ALPHA_TYPE_PREMULTIPLIED = 2,
    /*
     * UnPremultiplied format
     */
    PIXELMAP_ALPHA_TYPE_UNPREMULTIPLIED = 3,
}PIXELMAP_ALPHA_TYPE;

typedef enum {
    /*
    * Unknown format
    */
    PIXEL_FORMAT_UNKNOWN = 0,
    /*
    * RGB_565 format
    */
    PIXEL_FORMAT_RGB_565 = 2,
    /*
    * RGBA_8888 format
    */
    PIXEL_FORMAT_RGBA_8888 = 3,
    /*
    * BGRA_8888 format
    */
    PIXEL_FORMAT_BGRA_8888 = 4,
    /*
    * RGB_888 format
    */
    PIXEL_FORMAT_RGB_888 = 5,
    /*
    * ALPHA_8 format
    */
    PIXEL_FORMAT_ALPHA_8 = 6,
    /*
    * RGBA_F16 format
    */
    PIXEL_FORMAT_RGBA_F16 = 7,
    /*
    * NV21 format
    */
    PIXEL_FORMAT_NV21 = 8,
    /*
    * NV12 format
    */
    PIXEL_FORMAT_NV12 = 9,
    /*
    * RGBA_1010102 format
    */
    PIXEL_FORMAT_RGBA_1010102 = 10,
    /*
    * YCBCR_P010 format
    */
    PIXEL_FORMAT_YCBCR_P010 = 11,
    /*
    * YCRCB_P010 format
    */
    PIXEL_FORMAT_YCRCB_P010 = 12,
    /**
     * ALPHA_U8 format
     * @since 26.0.0
     */
    PIXEL_FORMAT_ALPHA_U8 = 15,
    /*
     * ALPHA_F16 format
     * @since 26.0.0
     */
    PIXEL_FORMAT_ALPHA_F16 = 16,
} PIXEL_FORMAT;

typedef enum {
    IMAGE_FORMAT_UNKNOWN,
    IMAGE_FORMAT_YUV_TYPE,
    IMAGE_FORMAT_RGB_TYPE
} IMAGE_FORMAT;

/**
 * @brief Defines the anti-aliasing level.
 *
 * @since 12
 */
typedef enum {
    /**
     * Nearest-neighbor interpolation algorithm
     */
    OH_PixelmapNative_AntiAliasing_NONE = 0,
    /**
     * Bilinear interpolation algorithm
     */
    OH_PixelmapNative_AntiAliasing_LOW = 1,
    /**
     * Bilinear interpolation algorithm with mipmap linear filtering
     */
    OH_PixelmapNative_AntiAliasing_MEDIUM = 2,
    /**
     * Cubic interpolation algorithm
     */
    OH_PixelmapNative_AntiAliasing_HIGH = 3,
} OH_PixelmapNative_AntiAliasingLevel;

/**
 * @brief Enumerates the HDR metadata types that need to be stored in Pixelmap.
 *
 * @since 12
 */
typedef enum {
    /**
     * Indicates the types of metadata that image needs to use.
     */
    HDR_METADATA_TYPE = 0,
    /**
     * Static metadata key.
     */
    HDR_STATIC_METADATA = 1,
    /**
     * Dynamic metadata key.
     */
    HDR_DYNAMIC_METADATA = 2,
    /**
     * Gainmap metadata key.
     */
    HDR_GAINMAP_METADATA = 3,
} OH_Pixelmap_HdrMetadataKey;

/**
 * @brief Value for HDR_METADATA_TYPE.
 *
 * @since 12
 */
typedef enum {
    /**
     * No metadata.
     */
    HDR_METADATA_TYPE_NONE = 0,
    /**
     * Indicates that metadata will be used for the base image.
     */
    HDR_METADATA_TYPE_BASE = 1,
    /**
     * Indicates that metadata will be used for the gainmap image.
     */
    HDR_METADATA_TYPE_GAINMAP = 2,
    /**
     * Indicates that metadata will be used for the alternate image.
     */
    HDR_METADATA_TYPE_ALTERNATE = 3,
} OH_Pixelmap_HdrMetadataType;

/**
 * @brief Value for HDR_DYNAMIC_METADATA.
 *
 * @since 12
 */
typedef struct OH_Pixelmap_HdrStaticMetadata {
    /**
     * The X-coordinate of the primary colors. The length of the array is three. Store in the order of r, g, b.
     */
    float displayPrimariesX[3];
    /**
     * The Y-coordinate of the primary colors. The length of the array is three. Store in the order of r, g, b.
     */
    float displayPrimariesY[3];
    /**
     * The X-coordinate of the white point value.
     */
    float whitePointX;
    /**
     * The Y-coordinate of the white point value.
     */
    float whitePointY;
    /**
     * Max luminance.
     */
    float maxLuminance;
    /**
     * Min luminance.
     */
    float minLuminance;
    /**
     * Maximun brightness of displayed content.
     */
    float maxContentLightLevel;
    /**
     * Maximun average brightness of displayed content.
     */
    float maxFrameAverageLightLevel;
} OH_Pixelmap_HdrStaticMetadata;

/**
 * @brief Value for HDR_DYNAMIC_METADATA.
 *
 * @since 12
 */
typedef struct OH_Pixelmap_HdrDynamicMetadata {
    /**
     * The value of dynamic metadata.
     */
    uint8_t* data;
    /**
     * The length of dynamic metadata.
     */
    uint32_t length;
} OH_Pixelmap_HdrDynamicMetadata;

/**
 * @brief Value for HDR_GAINMAP_METADATA.
 *
 * @since 12
 */
typedef struct OH_Pixelmap_HdrGainmapMetadata {
    /**
     * The version used by the writer.
     */
    uint16_t writerVersion;
    /**
     * The minmum version a parser needs to understand.
     */
    uint16_t minVersion;
    /**
     * The number of gain map channels, with a value of 1 or 3.
     */
    uint8_t gainmapChannelNum;
    /**
     * Indicate whether to use the color space of the base image.
     */
    bool useBaseColorFlag;
    /**
     * The baseline hdr headroom.
     */
    float baseHdrHeadroom;
    /**
     * The alternate hdr headroom.
     */
    float alternateHdrHeadroom;
    /**
     * The per-component max gain map values.
     */
    float gainmapMax[3];
    /**
     * The per-component min gain map values.
     */
    float gainmapMin[3];
    /**
     * The per-component gamma values.
     */
    float gamma[3];
    /**
     * The per-component baseline offset.
     */
    float baselineOffset[3];
    /**
     * The per-component alternate offset.
     */
    float alternateOffset[3];
} OH_Pixelmap_HdrGainmapMetadata;

/**
 * @brief Value for HDR_METADATA_KEY. Corresponding relationship with HDR_METADATA_KEY.
 *
 * @since 12
 */
typedef struct OH_Pixelmap_HdrMetadataValue {
    /**
     * The value corresponding to the HDR_METADATA_TYPE key
     */
    OH_Pixelmap_HdrMetadataType type;
    /**
     * The value corresponding to the HDR_STATIC_METADATA key
     */
    OH_Pixelmap_HdrStaticMetadata staticMetadata;
    /**
     * The value corresponding to the HDR_DYNAMIC_METADATA key
     */
    OH_Pixelmap_HdrDynamicMetadata dynamicMetadata;
    /**
     * The value corresponding to the HDR_GAINMAP_METADATA key
     */
    OH_Pixelmap_HdrGainmapMetadata gainmapMetadata;
} OH_Pixelmap_HdrMetadataValue;

/**
 * @brief Defines the options used for creating a pixel map.
 *
 * @since 12
 */
struct OH_Pixelmap_InitializationOptions;
typedef struct OH_Pixelmap_InitializationOptions OH_Pixelmap_InitializationOptions;

#ifdef CROSS_PLATFORM
Image_ErrorCode OH_PixelmapInitializationOptions_Create(OH_Pixelmap_InitializationOptions **options);
Image_ErrorCode OH_PixelmapInitializationOptions_SetWidth(OH_Pixelmap_InitializationOptions *options,
    uint32_t width);
Image_ErrorCode OH_PixelmapInitializationOptions_SetHeight(OH_Pixelmap_InitializationOptions *options,
    uint32_t height);
Image_ErrorCode OH_PixelmapInitializationOptions_SetPixelFormat(OH_Pixelmap_InitializationOptions *options,
    int32_t pixelFormat);
Image_ErrorCode OH_PixelmapInitializationOptions_SetAlphaType(OH_Pixelmap_InitializationOptions *options,
    int32_t alphaType);
Image_ErrorCode OH_PixelmapInitializationOptions_Release(OH_Pixelmap_InitializationOptions *options);
Image_ErrorCode OH_PixelmapNative_CreatePixelmap(uint8_t *data, size_t dataLength,
    OH_Pixelmap_InitializationOptions *options, OH_PixelmapNative **pixelmap);
Image_ErrorCode OH_PixelmapNative_ConvertPixelmapNativeToNapi(napi_env env, OH_PixelmapNative *pixelmapNative,
    napi_value *pixelmapNapi);
Image_ErrorCode OH_PixelmapNative_ConvertPixelmapNativeFromNapi(napi_env env, napi_value pixelmapNapi,
    OH_PixelmapNative **pixelmapNative);
Image_ErrorCode OH_PixelmapNative_Release(OH_PixelmapNative *pixelmap);
Image_ErrorCode OH_PixelmapNative_Destroy(OH_PixelmapNative **pixelmap);
#else
/**
 * @brief Create a for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_Create(OH_Pixelmap_InitializationOptions **options);

/**
 * @brief Get width number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param width the number of image width.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_GetWidth(OH_Pixelmap_InitializationOptions *options,
    uint32_t *width);

/**
 * @brief Set width number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param width the number of image width.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_SetWidth(OH_Pixelmap_InitializationOptions *options,
    uint32_t width);

/**
 * @brief Get height number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param height the number of image height.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_GetHeight(OH_Pixelmap_InitializationOptions *options,
    uint32_t *height);

/**
 * @brief Set height number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param height the number of image height.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_SetHeight(OH_Pixelmap_InitializationOptions *options,
    uint32_t height);

/**
 * @brief Get pixelFormat number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param pixelFormat the number of image pixelFormat.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_GetPixelFormat(OH_Pixelmap_InitializationOptions *options,
    int32_t *pixelFormat);

/**
 * @brief Set pixelFormat number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param pixelFormat the number of image pixelFormat.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_SetPixelFormat(OH_Pixelmap_InitializationOptions *options,
    int32_t pixelFormat);

/**
 * @brief Get pixelFormat number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param srcpixelFormat the number of image srcpixelFormat.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_GetSrcPixelFormat(OH_Pixelmap_InitializationOptions *options,
    int32_t *srcpixelFormat);

/**
 * @brief Set pixelFormat number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param srcpixelFormat the number of image srcpixelFormat.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_SetSrcPixelFormat(OH_Pixelmap_InitializationOptions *options,
    int32_t srcpixelFormat);

/**
 * @brief Get rowStride for InitializationOptions struct.
 *
 * @param options The InitializationOptions pointer will be operated.
 * @param rowStride the rowStride of image buffer.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if rowStride is null.
 * returns {@link Image_ErrorCode} IMAGE_UNKNOWN_ERROR - inner unknown error, maybe options is released.
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_GetRowStride(OH_Pixelmap_InitializationOptions *options,
    int32_t *rowStride);

/**
 * @brief Set rowStride number for InitializationOptions struct.
 *
 * @param options The InitializationOptions pointer will be operated.
 * @param rowStride the rowStride of image buffer.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if rowStride does not match width.
 * returns {@link Image_ErrorCode} IMAGE_UNKNOWN_ERROR - inner unknown error, maybe options is released.
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_SetRowStride(OH_Pixelmap_InitializationOptions *options,
    int32_t rowStride);

/**
 * @brief Get alphaType number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param alphaType the number of image alphaType.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_GetAlphaType(OH_Pixelmap_InitializationOptions *options,
    int32_t *alphaType);

/**
 * @brief Set alphaType number for InitializationOtions struct.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @param alphaType the number of image alphaType.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_SetAlphaType(OH_Pixelmap_InitializationOptions *options,
    int32_t alphaType);

/**
 * @brief Get editable for InitializationOptions struct.
 *
 * @param options The InitializationOptions pointer will be operated.
 * @param editable The boolean value representing the editable status.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if options or editable is invalid.
 * @since 18
 */
Image_ErrorCode OH_PixelmapInitializationOptions_GetEditable(OH_Pixelmap_InitializationOptions *options,
    bool *editable);

/**
 * @brief Set editable for InitializationOptions struct.
 *
 * @param options The InitializationOptions pointer will be operated.
 * @param editable The boolean value representing the editable status.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if options is invalid.
 * @since 18
 */
Image_ErrorCode OH_PixelmapInitializationOptions_SetEditable(OH_Pixelmap_InitializationOptions *options,
    bool editable);

/**
 * @brief delete InitializationOtions pointer.
 *
 * @param options The InitializationOtions pointer will be operated.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapInitializationOptions_Release(OH_Pixelmap_InitializationOptions *options);

/**
 * @brief Defines the pixel map information.
 *
 * @since 12
 */
struct OH_Pixelmap_ImageInfo;
typedef struct OH_Pixelmap_ImageInfo OH_Pixelmap_ImageInfo;

/**
 * @brief Create imageinfo struct  .
 *
 * @param info The imageinfo pointer will be operated.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_Create(OH_Pixelmap_ImageInfo **info);

/**
 * @brief Get width number for imageinfo struct.
 *
 * @param info The imageinfo pointer will be operated.
 * @param width The number of imageinfo width.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_GetWidth(OH_Pixelmap_ImageInfo *info, uint32_t *width);

/**
 * @brief Get height number for imageinfo struct.
 *
 * @param info The imageinfo pointer will be operated.
 * @param height The number of imageinfo height.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_GetHeight(OH_Pixelmap_ImageInfo *info, uint32_t *height);

/**
 * @brief Get alphaMode number for imageinfo struct.
 *
 * @param info The imageinfo pointer will be operated.
 * @param alphaMode The number of imageinfo alphaMode.
 * @return Image functions result code.
 *     {@link IMAGE_SUCCESS} if the execution is successful.
 *     {@link IMAGE_BAD_PARAMETER} pixelmapNative is nullptr, or pixelmapNapi is not a pixelmap.
 * @since 20
 */
Image_ErrorCode OH_PixelmapImageInfo_GetAlphaMode(OH_Pixelmap_ImageInfo *info, int32_t *alphaMode);

/**
 * @brief Get rowStride number for imageinfo struct.
 *
 * @param info The imageinfo pointer will be operated.
 * @param rowStride The number of imageinfo rowStride.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_GetRowStride(OH_Pixelmap_ImageInfo *info, uint32_t *rowStride);

/**
 * @brief Get pixelFormat number for imageinfo struct.
 *
 * @param info The imageinfo pointer will be operated.
 * @param pixelFormat The number of imageinfo pixelFormat.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_GetPixelFormat(OH_Pixelmap_ImageInfo *info, int32_t *pixelFormat);

/**
 * @brief Get density number for imageinfo struct.
 *
 * @param info The imageinfo pointer will be operated.
 * @param density The number of imageinfo density.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_GetAlphaType(OH_Pixelmap_ImageInfo *info, int32_t *alphaType);

/**
 * @brief Get isHdr boolean for imageinfo struct.
 *
 * @param info The imageinfo pointer will be operated.
 * @param isHdr Whether the image has a high dynamic range.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_GetDynamicRange(OH_Pixelmap_ImageInfo *info, bool *isHdr);

/**
 * @brief Delete imageinfo struct pointer.
 *
 * @param info The imageinfo pointer will be operated.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapImageInfo_Release(OH_Pixelmap_ImageInfo *info);

/**
 * @brief Creates a <b>PixelMap</b> object.
 *
 * @param data Color buffer in BGRA_8888 format.
 * @param dataLength Color buffer size in BGRA_8888 format.
 * @param options IPixel properties, including the alpha type, size, pixel format, and editable.
 * @param pixelmap Pixelmap pointer for created.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_CreatePixelmap(uint8_t *data, size_t dataLength,
    OH_Pixelmap_InitializationOptions *options, OH_PixelmapNative **pixelmap);

/**
 * @brief Creates a pixelmap based on options {@link OH_Pixelmap_InitializationOptions}, the memory type used by the
 * pixelmap can be specified by allocatorType {@link IMAGE_ALLOCATOR_MODE}. By default, the system selects the memory
 * type based on the image type, image size, platform capability, etc. When processing the pixelmap returned by this
 * interface, please always consider the impact of stride.
 *
 * @param data Input color buffer in BGRA_8888 format by default.
 * @param dataLength Length of input buffer in bytes.
 * @param options Pixelmap initialization properties including size, pixel format, alpha type, and editable flags.
 * @param allocator Indicate which memory type will be used by the returned pixelmap.
 * @param pixelmap Output parameter receiving the created pixelmap object pointer.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If the param is nullptr or invalid.
 *         {@link IMAGE_TOO_LARGE} too large data or image.
 *         {@link IMAGE_UNSUPPORTED_OPERATION} unsupported operations.
 *         {@link IMAGE_DMA_OPERATION_FAILED} DMA operation failed.
 *         {@link IMAGE_ALLOCATOR_MODE_UNSUPPROTED} unsupported allocator mode, e.g.,
 *         use share memory to create a HDR image as only DMA supported hdr metadata.
 * @since 20
 */
Image_ErrorCode OH_PixelmapNative_CreatePixelmapUsingAllocator(uint8_t *data, size_t dataLength,
    OH_Pixelmap_InitializationOptions *options, IMAGE_ALLOCATOR_MODE allocator, OH_PixelmapNative **pixelmap);

/**
 * @brief Convert a native <b>PixelMap</b> object to <b>PixelMap</b> napi object.
 *
 * @param env Indicates the NAPI environment pointer.
 * @param pixelmapNative Indicates a pointer to the <b>PixelMap</b> object created at the native layer.
 * @param pixelmapNapi the <b>PixelMap</b> pointer will be converted.
 * @return Image functions result code.
 *     {@link IMAGE_SUCCESS} if the execution is successful.
 *     {@link IMAGE_BAD_PARAMETER} If env, pixelmapNative, or pixelmapNapi is nullptr,
 *         or the NAPI wrapper cannot be created.
 * @note This API must be called on the thread associated with env.
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_ConvertPixelmapNativeToNapi(napi_env env, OH_PixelmapNative *pixelmapNative,
    napi_value *pixelmapNapi);

/**
 * @brief Convert a <b>PixelMap</b> napi object to native <b>PixelMap</b> object.
 *
 * @param env Indicates the NAPI environment pointer.
 * @param pixelmapNapi Indicates napi <b>PixelMap</b> object.
 * @param pixelmapNative Indicates native <b>PixelMap</b> pointer to created.
 * @return Image functions result code.
 *     {@link IMAGE_SUCCESS} if the execution is successful.
 *     {@link IMAGE_BAD_PARAMETER} pixelmapNative is nullptr, or pixelmapNapi is not a PixelMap
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_ConvertPixelmapNativeFromNapi(napi_env env, napi_value pixelmapNapi,
    OH_PixelmapNative **pixelmapNative);

/**
 * @brief Reads data of this pixel map to an Buffer. If this pixel map is created in the BGRA_8888 format,
 * the data read is the same as the original data.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param destination Buffer to which the image pixel map data will be written.
 * @param bufferSize Buffer size to which the image pixel map data will be written.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_ReadPixels(OH_PixelmapNative *pixelmap, uint8_t *destination, size_t *bufferSize);

/**
 * @brief Reads image data in an Buffer and writes the data to a Pixelmap object.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param source Buffer from which the image data will be read.
 * @param bufferSize Buffer size from which the image data will be read.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_WritePixels(OH_PixelmapNative *pixelmap, uint8_t *source, size_t bufferSize);

/**
 * @brief Writes pixel data in the specified pixel format from a buffer to the entire PixelMap.
 *
 * Supported source pixel formats are {@link PIXEL_FORMAT_BGRA_8888}, {@link PIXEL_FORMAT_RGBA_8888},
 * {@link PIXEL_FORMAT_RGB_888}, {@link PIXEL_FORMAT_RGB_565}, and {@link PIXEL_FORMAT_RGBA_F16}.
 * RGBA_F16 source values are treated as normalized values in the range [0, 1]; values outside the range are clamped.
 * Supported PixelMap pixel formats are {@link PIXEL_FORMAT_BGRA_8888}, {@link PIXEL_FORMAT_RGBA_8888},
 * {@link PIXEL_FORMAT_RGB_888}, {@link PIXEL_FORMAT_RGB_565}, {@link PIXEL_FORMAT_RGBA_F16},
 * {@link PIXEL_FORMAT_RGBA_1010102}, and ARGB_8888. Writing to a PixelMap in any other format, including YUV, ASTC,
 * and alpha-only formats, is not supported; this is checked before whether the PixelMap is editable.
 * Source rows must be tightly packed without row padding. The minimum required buffer size is the PixelMap width
 * multiplied by the PixelMap height and the number of bytes per pixel of sourcePixelFormat. To write source data with
 * a customized row stride or offset, use {@link OH_PixelmapNative_WritePixelsToAreaWithPixelFormat}.
 *
 * This function executes synchronously and may allocate memory and convert pixel data. Execution time depends on the
 * number of pixels and the pixel formats. For large images, call this function from a worker thread to avoid blocking
 * the UI thread. The source buffer must remain valid and unchanged until this function returns.
 * The caller must serialize access to the same PixelMap, including reads, writes, pixel access, and release.
 * Do not make reentrant calls on the same PixelMap or call this function from a signal handler.
 * If the PixelMap is locked or not editable, this function returns IMAGE_UNSUPPORTED_OPERATION without waiting for
 * it to become writable. Failed operations are not automatically retried.
 * A failed write does not guarantee that the PixelMap pixel data remains unchanged. Do not use the pixel contents
 * from a failed write; restore them from a known-good source or recreate the PixelMap after resolving the failure.
 * For parameter or conversion errors, correct the input or select a supported format. For copy errors, check the
 * available memory and buffer validity before performing another write.
 *
 * @param pixelmap [in,out] Pointer to the PixelMap whose pixel data will be modified. This pointer must not be NULL.
 * @param source [in] Pointer to the source pixel buffer. This pointer must not be NULL.
 * @param bufferSize [in] Size of the source buffer, in bytes. It must be at least the minimum required buffer size
 *     described above.
 * @param sourcePixelFormat [in] Pixel format of the source data.
 *     BGRA_8888, RGBA_8888, RGB_888, RGB_565, and RGBA_F16 are supported.
 * @return <ul>
 *         <li>{@link IMAGE_SUCCESS} if the operation is successful.</li>
 *         <li>{@link IMAGE_UNSUPPORTED_OPERATION} if the PixelMap is not editable or is locked.</li>
 *         <li>{@link IMAGE_UNSUPPORTED_CONVERSION} if the PixelMap pixel format is not one of the supported
 *             PixelMap pixel formats listed above.</li>
 *         <li>{@link IMAGE_INVALID_PARAMETER} if pixelmap or source is NULL, bufferSize is insufficient, or
 *             sourcePixelFormat is invalid or unsupported.</li>
 *         <li>{@link IMAGE_COPY_FAILED} if the pixel data cannot be copied or converted.</li>
 *         </ul>
 * @since 26.2.0
 */
Image_ErrorCode OH_PixelmapNative_WritePixelsWithPixelFormat(OH_PixelmapNative *pixelmap, const uint8_t *source,
    uint32_t bufferSize, PIXEL_FORMAT sourcePixelFormat);

/**
 * @brief Reads data from a certain area of the PixelMap to a buffer. The resulting data will be in BGRA_8888 format.
 *
 * @param pixelmap The PixelMap to be read.
 * @param area Area of the PixelMap to read the data. Data will be read and copied into area->pixels.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. pixelmap or area is incorrect.
 *         {@link IMAGE_UNKNOWN_ERROR} Internal unknown error, e.g. unsupported pixel format.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_ReadPixelsFromArea(OH_PixelmapNative *pixelmap, Image_PositionArea *area);

/**
 * @brief Writes data from a buffer to a certain area of the PixelMap. The source data should be in BGRA_8888 format.
 *
 * @param pixelmap The PixelMap to be written.
 * @param area Area of the PixelMap to write the data.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. pixelmap or area is incorrect.
 *         {@link IMAGE_UNSUPPORTED_OPERATION} If the PixelMap is not editable.
 *         {@link IMAGE_UNKNOWN_ERROR} Internal unknown error, e.g. unsupported pixel format.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_WritePixelsToArea(OH_PixelmapNative *pixelmap, Image_PositionArea *area);

/**
 * @brief Writes pixel data in the specified pixel format from a buffer to a certain area of the PixelMap.
 *
 * Supported source pixel formats are {@link PIXEL_FORMAT_BGRA_8888}, {@link PIXEL_FORMAT_RGBA_8888},
 * {@link PIXEL_FORMAT_RGB_888}, {@link PIXEL_FORMAT_RGB_565}, and {@link PIXEL_FORMAT_RGBA_F16}.
 * RGBA_F16 source values are treated as normalized values in the range [0, 1]; values outside the range are clamped.
 * Supported PixelMap pixel formats are {@link PIXEL_FORMAT_BGRA_8888}, {@link PIXEL_FORMAT_RGBA_8888},
 * {@link PIXEL_FORMAT_RGB_888}, {@link PIXEL_FORMAT_RGB_565}, {@link PIXEL_FORMAT_RGBA_F16},
 * {@link PIXEL_FORMAT_RGBA_1010102}, and ARGB_8888. Writing to a PixelMap in any other format, including YUV, ASTC,
 * and alpha-only formats, is not supported; this is checked before whether the PixelMap is editable.
 * Pixels outside area->region are not modified.
 * area->stride must be greater than or equal to area->region.width multiplied by the number of bytes per pixel of
 * sourcePixelFormat. The minimum required buffer size is calculated as follows:
 * area->offset + (area->region.height - 1) * area->stride +
 * area->region.width * bytesPerPixel(sourcePixelFormat).
 *
 * This function executes synchronously and may allocate memory and convert pixel data. Execution time depends on the
 * number of pixels in the region and the pixel formats. For large regions, call this function from a worker thread
 * to avoid blocking the UI thread. The area information and source pixel buffer must remain valid and unchanged
 * until this function returns.
 * The caller must serialize access to the same PixelMap, including reads, writes, pixel access, and release.
 * Do not make reentrant calls on the same PixelMap or call this function from a signal handler.
 * If the PixelMap is locked or not editable, this function returns IMAGE_UNSUPPORTED_OPERATION without waiting for
 * it to become writable. Failed operations are not automatically retried.
 * A failed write does not guarantee that the pixel data in the specified region remains unchanged. Do not use the
 * pixel contents from a failed write; restore them from a known-good source or recreate the PixelMap after resolving
 * the failure. For parameter or conversion errors, correct the input or select a supported format. For copy
 * errors, check the available memory and buffer validity before performing another write.
 *
 * @param pixelmap [in,out] Pointer to the PixelMap whose pixel data will be modified. This pointer must not be NULL.
 * @param area [in] Pointer to the area information. Both area and area->pixels must not be NULL.
 *     Pixel data is read from area->pixels and written to area->region. The source buffer size area->pixelsSize
 *     must be at least the minimum required buffer size described above.
 * @param sourcePixelFormat [in] Pixel format of the source data.
 *     BGRA_8888, RGBA_8888, RGB_888, RGB_565, and RGBA_F16 are supported.
 * @return <ul>
 *         <li>{@link IMAGE_SUCCESS} if the operation is successful.</li>
 *         <li>{@link IMAGE_UNSUPPORTED_OPERATION} if the PixelMap is not editable or is locked.</li>
 *         <li>{@link IMAGE_UNSUPPORTED_CONVERSION} if the PixelMap pixel format is not one of the supported
 *             PixelMap pixel formats listed above.</li>
 *         <li>{@link IMAGE_INVALID_PARAMETER} if pixelmap, area, or area->pixels is NULL; the buffer size, offset,
 *             stride, or region is invalid; or sourcePixelFormat is invalid or unsupported.</li>
 *         <li>{@link IMAGE_COPY_FAILED} if the pixel data cannot be copied or converted.</li>
 *         </ul>
 * @since 26.2.0
 */
Image_ErrorCode OH_PixelmapNative_WritePixelsToAreaWithPixelFormat(OH_PixelmapNative *pixelmap,
    const Image_PositionArea *area, PIXEL_FORMAT sourcePixelFormat);

/**
 * @brief Get argb pixel buffer from pixelmap.
 *
 * @param pixelmap The Pixelmap pointer to be operated.
 * @param destination Buffer to which the image pixel map data will be written.
 * @param bufferSize Buffer size to which the image pixel map data will be written.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If invalid parameter, destination and bufferSize are incorrect.
 *         {@link IMAGE_UNSUPPORTED_CONVERSION} If format does not support conversion to argb or conversion failed.
 *         {@link IMAGE_ALLOC_FAILED} If device has no memory.
 *         {@link IMAGE_COPY_FAILED} If memory copy failed.
 * @see OH_PixelmapNative
 * @since 13
 */
Image_ErrorCode OH_PixelmapNative_GetArgbPixels(OH_PixelmapNative *pixelmap, uint8_t *destination, size_t *bufferSize);

/**
 * @brief Convert {@link OH_PixelmapNative} to standard dynamic range.
 *
 * @param pixelmap The Pixelmap pointer will be operated. Pointer connot be null.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - The operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - Parameter error.Possible causes:Parameter verification failed.
 * returns {@link Image_ErrorCode} IMAGE_UNSUPPORTED_OPERATION - Unsupported operation.Pixelmap can't be converted.
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_ToSdr(OH_PixelmapNative *pixelmap);

/**
 * @brief Obtains pixel map information of this image.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param imageInfo Indicates the pointer to the image information.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative OH_Pixelmap_ImageInfo
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_GetImageInfo(OH_PixelmapNative *pixelmap, OH_Pixelmap_ImageInfo *imageInfo);

/**
 * @brief Sets opacity of the PixelMap. Every pixel will be set to the same opacity value.
 *
 * @param pixelmap Pointer of the PixelMap to be modified.
 * @param value The target opacity value to be set.
 *     The valid range is (0.0, 1.0] where 1.0 is fully opaque and becoming more transparent as it approaches 0.0.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} The PixelMap has been released.
 *     {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation because the PixelMap is locked.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter.
 *         Possible causes: 1. The rate is out of range. 2. The parameter is null.
 *     {@link IMAGE_UNSUPPORTED_DATA_FORMAT} Unsupported data format. Possible cause: Alpha type is not supported.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_SetOpacity(OH_PixelmapNative *pixelmap, float value);

/**
 * @brief Sets an opacity rate for this image pixel map.
 *     It is recommended to use {@link OH_PixelmapNative_SetOpacity}.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param rate Opacity rate to set. The value ranges from 0 to 1.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_Opacity(OH_PixelmapNative *pixelmap, float rate);

/**
 * @brief Scales the PixelMap in the horizontal and/or vertical dimensions.
 *
 * @param pixelmap Pointer of the PixelMap to be scaled.
 * @param scaleX The scale ratio of width.
 * @param scaleY The scale ratio of height.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} The PixelMap has been released.
 *     {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation because the PixelMap is locked.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter. Possible cause: The parameter is null.
 *     {@link IMAGE_ALLOC_FAILED} Failed to allocate memory.
 *         Possible causes: 1. The resulting PixelMap size is too large. 2. The system is out of memory.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_ApplyScale(OH_PixelmapNative *pixelmap, float scaleX, float scaleY);

/**
 * @brief Scales this image based on the input width and height.
 *     It is recommended to use {@link OH_PixelmapNative_ApplyScale}.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param scaleX Scaling ratio of the width.
 * @param scaleY Scaling ratio of the height.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_Scale(OH_PixelmapNative *pixelmap, float scaleX, float scaleY);

/**
 * @brief Scales the PixelMap in the horizontal and/or vertical dimensions with anti-aliasing.
 *
 * @param pixelmap Pointer of the PixelMap to be scaled.
 * @param scaleX The scale ratio of width.
 * @param scaleY The scale ratio of height.
 * @param level The anti-aliasing algorithm to be used. Values outside the defined range use
 *     {@link OH_PixelmapNative_AntiAliasing_NONE}.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} The PixelMap has been released.
 *     {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation because the PixelMap is locked.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter. Possible cause: The parameter is null.
 *     {@link IMAGE_ALLOC_FAILED} Failed to allocate memory.
 *         Possible causes: 1. The resulting PixelMap size is too large. 2. The system is out of memory.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_ApplyScaleWithAntiAliasing(OH_PixelmapNative *pixelmap, float scaleX, float scaleY,
    OH_PixelmapNative_AntiAliasingLevel level);

/**
 * @brief Scales this image based on the input width and height with anti-aliasing.
 *     It is recommended to use {@link OH_PixelmapNative_ApplyScaleWithAntiAliasing}.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param scaleX Scaling ratio of the width.
 * @param scaleY Scaling ratio of the height.
 * @param level The anti-aliasing algorithm to be used. Values outside the defined range use
 *     {@link OH_PixelmapNative_AntiAliasing_NONE}.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if invalid parameter, x and y are incorrect.
 * returns {@link Image_ErrorCode} IMAGE_TOO_LARGE - if image is too large.
 * returns {@link Image_ErrorCode} IMAGE_ALLOC_FAILED - if device has no memory.
 * returns {@link Image_ErrorCode} IMAGE_UNKNOWN_ERROR - inner unknown error, maybe source pixelmap is released.
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_ScaleWithAntiAliasing(OH_PixelmapNative *pixelmap, float scaleX, float scaleY,
    OH_PixelmapNative_AntiAliasingLevel level);

/**
 * @brief Repositions the PixelMap in the horizontal and/or vertical directions.
 *
 * @param pixelmap Pointer of the PixelMap to be translated.
 * @param x The distance in pixels to move in the horizontal direction.
 * @param y The distance in pixels to move in the vertical direction.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} The PixelMap has been released.
 *     {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation because the PixelMap is locked.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter. Possible cause: The parameter is null.
 *     {@link IMAGE_ALLOC_FAILED} Failed to allocate memory.
 *         Possible causes: 1. The resulting PixelMap size is too large. 2. The system is out of memory.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_ApplyTranslate(OH_PixelmapNative *pixelmap, float x, float y);

/**
 * @brief Translates this image based on the input coordinates.
 *     It is recommended to use {@link OH_PixelmapNative_ApplyTranslate}.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param x The distance to be translate in the X direction.
 * @param y The distance to be translate in the Y direction.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_Translate(OH_PixelmapNative *pixelmap, float x, float y);

/**
 * @brief Creates a PixelMap with only alpha channel from the source PixelMap.
 *
 * @param srcPixelmap The source PixelMap that provides alpha channel data.
 * @param dstPixelmap The target PixelMap to be created.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. srcPixelmap or dstPixelmap is incorrect.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_CreateAlphaPixelmap(OH_PixelmapNative *srcPixelmap, OH_PixelmapNative **dstPixelmap);

/**
 * @brief Clones a PixelMap from the source PixelMap.
 *
 * @param srcPixelmap The source PixelMap to be cloned.
 * @param dstPixelmap The target PixelMap to be created.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. srcPixelmap or dstPixelmap is incorrect.
 *         {@link IMAGE_UNSUPPORTED_DATA_FORMAT} If the pixel format is unsupported.
 *         {@link IMAGE_TOO_LARGE} If the PixelMap size is too large.
 *         {@link IMAGE_INIT_FAILED} If the PixelMap initialization failed.
 *         {@link IMAGE_ALLOC_FAILED} If the copying of PixelMap data failed.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_Clone(OH_PixelmapNative *srcPixelmap, OH_PixelmapNative **dstPixelmap);

/**
 * @brief Creates a cropped and then scaled PixelMap based on the source PixelMap.
 *
 * @param srcPixelmap The source PixelMap.
 * @param region The crop region.
 * @param scale The scale ratio of width and height.
 * @param level The scaling interpolation algorithm to be used. Values outside the defined range use
 *     {@link OH_PixelmapNative_AntiAliasing_NONE}.
 * @param dstPixelmap The target PixelMap to be created.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. srcPixelmap, region, scale, or dstPixelmap is
 *                                     incorrect.
 *         {@link IMAGE_UNSUPPORTED_DATA_FORMAT} If the pixel format is unsupported.
 *         {@link IMAGE_TOO_LARGE} If the PixelMap size is too large.
 *         {@link IMAGE_INIT_FAILED} If the PixelMap initialization failed.
 *         {@link IMAGE_ALLOC_FAILED} If the copying of PixelMap data failed.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_CreateCroppedAndScaledPixelMap(OH_PixelmapNative *srcPixelmap, Image_Region *region,
    Image_Scale *scale, OH_PixelmapNative_AntiAliasingLevel level, OH_PixelmapNative **dstPixelmap);

/**
 * @brief Create a scaled pixelmap based on the source pixelmap and the input width and height.
 *
 * @param srcPixelmap The source native pixelmap.
 * @param dstPixelmap The destination native pixelmap for create.
 * @param scaleX Scaling ratio of the width.
 * @param scaleY Scaling ratio of the height.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the execution is successful.
 *         {@link IMAGE_BAD_PARAMETER} If the param is nullptr or invalid.
 * @see OH_PixelmapNative
 * @since 16
 */
Image_ErrorCode OH_PixelmapNative_CreateScaledPixelMap(OH_PixelmapNative *srcPixelmap, OH_PixelmapNative **dstPixelmap,
    float scaleX, float scaleY);

/**
 * @brief Create a scaled pixelmap based on the source pixelmap and the input width and height with anti-aliasing.
 *
 * @param srcPixelmap The source native pixelmap.
 * @param dstPixelmap The destination native pixelmap for create.
 * @param scaleX Scaling ratio of the width.
 * @param scaleY Scaling ratio of the height.
 * @param level The anti-aliasing algorithm to be used. Values outside the defined range use
 *     {@link OH_PixelmapNative_AntiAliasing_NONE}.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the execution is successful.
 *         {@link IMAGE_BAD_PARAMETER} If the param is nullptr or invalid.
 *         {@link IMAGE_TOO_LARGE} If image is too large.
 *         {@link IMAGE_ALLOC_FAILED} If device has no memory.
 * @see OH_PixelmapNative
 * @since 16
 */
Image_ErrorCode OH_PixelmapNative_CreateScaledPixelMapWithAntiAliasing(OH_PixelmapNative *srcPixelmap,
    OH_PixelmapNative **dstPixelmap, float scaleX, float scaleY, OH_PixelmapNative_AntiAliasingLevel level);

/**
 * @brief Rotates the PixelMap.
 *     Note: YUV format PixelMaps only support rotation angles that are multiples of 90 degrees.
 *
 * @param pixelmap Pointer of the PixelMap to be rotated.
 * @param angle The rotation angle in degrees.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} The PixelMap has been released.
 *     {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation because the PixelMap is locked.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter. Possible cause: The parameter is null.
 *     {@link IMAGE_ALLOC_FAILED} Failed to allocate memory.
 *         Possible causes: 1. The resulting PixelMap size is too large. 2. The system is out of memory.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_ApplyRotate(OH_PixelmapNative *pixelmap, float angle);

/**
 * @brief Rotates this image based on the input angle.
 *     It is recommended to use {@link OH_PixelmapNative_ApplyRotate}.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param angle Angle to rotate.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_Rotate(OH_PixelmapNative *pixelmap, float angle);

/**
 * @brief Flips the PixelMap in the horizontal and/or vertical directions.
 *
 * @param pixelmap Pointer of the PixelMap to be flipped.
 * @param shouldFlipHorizontally Whether to flip horizontally.
 * @param shouldFlipVertically Whether to flip vertically.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} The PixelMap has been released.
 *     {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation because the PixelMap is locked.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter. Possible cause: The parameter is null.
 *     {@link IMAGE_ALLOC_FAILED} Failed to allocate memory. Possible cause: The system is out of memory.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_ApplyFlip(OH_PixelmapNative *pixelmap, bool shouldFlipHorizontally,
    bool shouldFlipVertically);

/**
 * @brief Flips this image horizontally or vertically, or both.
 *     It is recommended to use {@link OH_PixelmapNative_ApplyFlip}.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param shouldFlipHorizontally Whether to flip the image horizontally.
 * @param shouldFlipVertically Whether to flip the image vertically.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} - The operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} - Parameter error.Possible causes:
 *         1.pixelmap is nullptr.
 *         2.pixelmap's inner pixelmap is nullptr.
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_Flip(OH_PixelmapNative *pixelmap, bool shouldFlipHorizontally,
    bool shouldFlipVertically);

/**
 * @brief Crops the PixelMap.
 *
 * @param pixelmap Pointer of the PixelMap to be cropped.
 * @param region Pointer of the region to crop.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} The PixelMap has been released.
 *     {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation because the PixelMap is locked.
 *     {@link IMAGE_INVALID_REGION} The specified region is invalid or out of range.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter. Possible cause: Any parameter is null.
 *     {@link IMAGE_ALLOC_FAILED} Failed to allocate memory.
 *         Possible causes: 1. Failed to process pixel data. 2. The system is out of memory.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_ApplyCrop(OH_PixelmapNative *pixelmap, Image_Region *region);

/**
 * @brief Crops this image based on the input size.
 *     It is recommended to use {@link OH_PixelmapNative_ApplyCrop}.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @param region Area size, read according to area.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_Crop(OH_PixelmapNative *pixelmap, Image_Region *region);

/**
 * @brief Releases an <b>OH_PixelmapNative</b> object.
 *
 * @param pixelmap The Pixelmap pointer will be operated.
 * @return Returns {@link Image_ErrorCode}
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_Release(OH_PixelmapNative *pixelmap);

/**
 * @brief Destroys an <b>OH_PixelmapNative</b> object and deallocates its resources.
 *
 * @param pixelmap A pointer to the OH_PixelmapNative pointer to destroy.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if pixelmap is null or *pixelmap is null.
 * @since 18
 */
Image_ErrorCode OH_PixelmapNative_Destroy(OH_PixelmapNative **pixelmap);

/**
 * @brief Converts the alpha type of the PixelMap to either premultiplied or unpremultiplied.
 *     The conversion only supports pixel formats that have an alpha channel, except RGBA_F16.
 *
 * @param srcPixelmap The source PixelMap containing pixel data to be converted.
 * @param dstPixelmap An empty destination PixelMap that must have the same properties (width, height,
 *     pixel format, etc.) as the source PixelMap, except that its alpha type must be opposite to that of
 *     the source (premultiplied vs. unpremultiplied). The converted pixel data will be written into this PixelMap.
 * @param toPremul Specifies the conversion direction. If true, converts from unpremultiplied to premultiplied alpha;
 *     if false, converts from premultiplied to unpremultiplied alpha.
 * @return Function result code:
 *     {@link IMAGE_SUCCESS} The operation is successful.
 *     {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get image data.
 *         Possible cause: Internal data is corrupted. Please check the logs for detailed information.
 *     {@link IMAGE_PIXELMAP_RELEASED} Either PixelMap has been released.
 *     {@link IMAGE_INVALID_PARAMETER} Invalid parameter.
 *         Possible causes: 1. Either PixelMap does not meet the requirements. 2. Any parameter is null.
 *     {@link IMAGE_UNSUPPORTED_DATA_FORMAT} Unsupported pixel format for either PixelMap.
 * @since 26.0.0
 */
Image_ErrorCode OH_PixelmapNative_ConvertAlphaType(OH_PixelmapNative *srcPixelmap, OH_PixelmapNative *dstPixelmap,
    const bool toPremul);

/**
 * @brief Converting images to alpha format
 *     It is recommended to use {@link OH_PixelmapNative_ConvertAlphaType}.
 *
 * @param srcpixelmap The source pixel map pointer will be operated.
 * @param dstpixelmap The destination pixel map pointer will be operated.
 * @param isPremul Whether it is pre-multiplied, true for prediction, false for non-pre-multiplied.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_ConvertAlphaFormat(OH_PixelmapNative* srcpixelmap,
    OH_PixelmapNative* dstpixelmap, const bool isPremul);

/**
 * @brief Create a empty <b>PixelMap</b> object.
 *
 * @param options IPixel properties, including the alpha type, size, pixel format, and editable.
 * @param pixelmap Pixelmap pointer for created.
 * @return Returns {@link Image_ErrorCode}
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_CreateEmptyPixelmap(OH_Pixelmap_InitializationOptions *options,
    OH_PixelmapNative **pixelmap);

/**
 * @brief Creates a empty pixelmap based on options {@link OH_Pixelmap_InitializationOptions},
 * the memory type used by the pixelmap can be specified by
 * allocatorType {@link IMAGE_ALLOCATOR_MODE}. By default, the system selects the memory
 * type based on the image type, image size, platform capability, etc. When processing the pixelmap returned by this
 * interface, please always consider the impact of stride.
 *
 * @param options Pixelmap initialization properties including size, pixel format, alpha type, and editable flags.
 * @param allocator Indicate which memory type will be used by the returned pixelmap.
 * @param pixelmap Output parameter receiving the created pixelmap object pointer.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If the param is nullptr or invalid.
 *         {@link IMAGE_TOO_LARGE} too large data or image.
 *         {@link IMAGE_UNSUPPORTED_OPERATION} unsupported operations.
 *         {@link IMAGE_ALLOCATOR_MODE_UNSUPPROTED} unsupported allocator mode, e.g., use
 *         share memory to create a HDR image as only DMA supported hdr metadata.
 * @since 20
 */
Image_ErrorCode OH_PixelmapNative_CreateEmptyPixelmapUsingAllocator(
    OH_Pixelmap_InitializationOptions *options, IMAGE_ALLOCATOR_MODE allocator, OH_PixelmapNative **pixelmap);

/**
 * @brief Creates a PixelMap from a Surface with the Surface ID.
 *
 * @param surfaceId The Surface ID.
 * @param length Length of the Surface ID.
 * @param pixelmap The PixelMap to be created.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. surfaceId or pixelmap is incorrect.
 *         {@link IMAGE_CREATE_PIXELMAP_FAILED} If the PixelMap creation failed.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_CreatePixelmapFromSurface(const char *surfaceId, size_t length,
    OH_PixelmapNative **pixelmap);

/**
 * @brief Creates a PixelMap object based on the ID of a Surface with transformation.
 *
 * @param surfaceId ID of the Surface.
 * @param length Length of the Surface ID.
 * @param transformEnabled Whether to inverse transform the PixelMap to cancel out the transformation from the Surface.
 *     If true, the PixelMap will be transformed by the same amount from the Surface but in a reversed direction;
 *     if false, the PixelMap will not be transformed.
 * @param pixelmap The PixelMap to be created.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} Operation is successful.
 *         {@link IMAGE_INVALID_PARAMETER} Invalid parameter, e.g. surfaceId or pixelmap is incorrect.
 *         {@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation, e.g. on cross-platform.
 *         {@link IMAGE_GET_IMAGE_DATA_FAILED} Failed to get the data from Surface.
 *         {@link IMAGE_CREATE_PIXELMAP_FAILED} Failed to create the PixelMap.
 * @see OH_PixelmapNative
 * @since 23
 */
Image_ErrorCode OH_PixelmapNative_CreatePixelmapFromSurfaceWithTransformation(const char *surfaceId, size_t length,
    bool transformEnabled, OH_PixelmapNative **pixelmap);

/**
 * @brief Creates a PixelMap from a native buffer. If the native buffer usage is not configured with CPU access
 * permissions, then the creation is not supported.
 * Supports creation with pixel format RGBA_8888, NV21, NV12, YCBCR_P010, YCRCB_P010.
 *
 * @param nativeBuffer The native buffer that contains PixelMap data.
 * @param pixelmap The PixelMap to be created.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. nativeBuffer or pixelmap is incorrect,
 *                                     unsupported pixel format, or unconfigured CPU access permissions.
 *         {@link IMAGE_CREATE_PIXELMAP_FAILED} If the PixelMap creation failed.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_CreatePixelmapFromNativeBuffer(OH_NativeBuffer *nativeBuffer,
    OH_PixelmapNative **pixelmap);

/**
 * @brief Convert the image format based on the input target pixel format.
 *
 * @param srcPixelMap Source Image PixelMap.
 * @param destPixelMap Destination Image PixelMap.
 * @param destPixelFormat Destination Image PixelFormat.
 * @return Returns {@link Image_ErrorCode} IMAGE_RESULT_SUCCESS - if the operation is successful.
 * @since 12
 */
Image_ErrorCode OH_PixelMapNative_ConvertPixelFormat(OH_PixelmapNative *srcPixelMap, OH_PixelmapNative **destPixelMap,
                                                     int32_t destPixelFormat);

/**
 * @brief Get metadata.
 *
 * @param pixelmap The Pixelmap pointer to be operated.
 * @param key Type of metadata.
 * @param value Value of metadata.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if invalid parameter, key and value are incorrect.
 * returns {@link Image_ErrorCode} IMAGE_DMA_NOT_EXIST - if DMA memory dose not exist.
 * returns {@link Image_ErrorCode} IMAGE_COPY_FAILED - if memory copy failed.
 * @see OH_PixelMapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_GetMetadata(OH_PixelmapNative *pixelmap, OH_Pixelmap_HdrMetadataKey key,
    OH_Pixelmap_HdrMetadataValue **value);

/**
 * @brief Set metadata.
 *
 * @param pixelmap The Pixelmap pointer to be operated.
 * @param key Type of metadata.
 * @param value Value of metadata.
 * @return Returns {@link Image_ErrorCode} IMAGE_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if invalid parameter, key and value are incorrect.
 * returns {@link Image_ErrorCode} IMAGE_DMA_NOT_EXIST - if DMA memory dose not exist.
 * returns {@link Image_ErrorCode} IMAGE_COPY_FAILED - if memory copy failed.
 * @see OH_PixelMapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_SetMetadata(OH_PixelmapNative *pixelmap, OH_Pixelmap_HdrMetadataKey key,
    OH_Pixelmap_HdrMetadataValue *value);

/**
 * @brief Get the native buffer from the PixelMap.
 *        If the PixelMap is associated with purgeable memory, calling this API restores reclaimed content and
 *        permanently disables purgeable memory for the PixelMap.
 *
 * @param pixelmap The PixelMap to get the native buffer from.
 * @param nativeBuffer The native buffer to retrieve.
 * @return Returns {@link Image_ErrorCode} IMAGE_RESULT_SUCCESS - if the operation is successful.
 * returns {@link Image_ErrorCode} IMAGE_BAD_PARAMETER - if invalid parameter, pixelmap or nativeBuffer is null.
 * returns {@link Image_ErrorCode} IMAGE_DMA_NOT_EXIST - if DMA memory dose not exist.
 * returns {@link Image_ErrorCode} IMAGE_DMA_OPERATION_FAILED - if operations related to DMA memory has failed.
 * @see OH_PixelmapNative
 * @since 12
 */
Image_ErrorCode OH_PixelmapNative_GetNativeBuffer(OH_PixelmapNative *pixelmap, OH_NativeBuffer **nativeBuffer);

/**
 * @brief Get the native colorspace from the PixelMap.
 *
 * @param pixelmap The native pixelmap to get the native colorspace from.
 * @param colorSpaceNative The native colorspace to retrieve.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the execution is successful.
 *         {@link IMAGE_BAD_PARAMETER} The param of pixelmap or colorSpaceNative is nullptr or invalid.
 * @see OH_PixelmapNative
 * @since 13
 */
Image_ErrorCode OH_PixelmapNative_GetColorSpaceNative(OH_PixelmapNative *pixelmap,
    OH_NativeColorSpaceManager **colorSpaceNative);

/**
 * @brief Set the native colorspace for the PixelMap.
 *
 * @param pixelmap The native pixelmap to set the native colorspace for.
 * @param colorSpaceNative The native colorspace to set.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the execution is successful.
 *         {@link IMAGE_BAD_PARAMETER} The param of pixelmap or colorSpaceNative is nullptr or invalid.
 * @see OH_PixelmapNative
 * @since 13
 */
Image_ErrorCode OH_PixelmapNative_SetColorSpaceNative(OH_PixelmapNative *pixelmap,
    OH_NativeColorSpaceManager *colorSpaceNative);

/**
 * @brief Set pixelmap memory name.
 *
 * @param pixelmap The Pixelmap pointer to be operated.
 * @param name The pointer of name that needs to be set.
 * @param size The size of name size that needs to be set.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If invalid parameter, name and size are incorrect.
 *         {@link IMAGE_UNSUPPORTED_MEMORY_FORMAT} If memory format is unsupported.
 * @see OH_PixelmapNative
 * @since 13
 */
Image_ErrorCode OH_PixelmapNative_SetMemoryName(OH_PixelmapNative *pixelmap, char *name, size_t *size);

/**
 * @brief Get the total number of bytes occupied by all pixels in the Pixelmap, without any padding.
 *
 * @param pixelmap The Pixelmap pointer to be operated.
 * @param byteCount The total number of bytes to be retrieved.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If invalid parameter, pixelmap or byteCount are invalid.
 * @see OH_PixelmapNative
 * @since 16
 */
Image_ErrorCode OH_PixelmapNative_GetByteCount(OH_PixelmapNative *pixelmap, uint32_t *byteCount);

/**
 * @brief Get the size of the allocated memory used to store this pixelmap's pixels.
 *
 * @param pixelmap The Pixelmap pointer to be operated.
 * @param allocationByteCount The size of the allocated memory.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If invalid parameter, pixelmap or allocationByteCount are invalid.
 * @see OH_PixelmapNative
 * @since 16
 */
Image_ErrorCode OH_PixelmapNative_GetAllocationByteCount(OH_PixelmapNative *pixelmap, uint32_t *allocationByteCount);

/**
 * @brief Obtains the memory address of a PixelMap and locks the memory.
 *        When the memory is locked, any operation that modifies or releases the PixelMap will fail and return
 *        {@link IMAGE_BAD_PARAMETER}.
 *        If the PixelMap is associated with purgeable memory, calling this API restores reclaimed content and
 *        permanently disables purgeable memory for the PixelMap.
 *
 * @param pixelmap The PixelMap pointer to be operated.
 * @param addr The double pointer to the memory address of the PixelMap.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If invalid parameter, pixelmap or addr are invalid.
 *         {@link IMAGE_LOCK_UNLOCK_FAILED} If memory failed to be locked.
 * @see OH_PixelmapNative
 * @since 15
 */
Image_ErrorCode OH_PixelmapNative_AccessPixels(OH_PixelmapNative *pixelmap, void **addr);

/**
 * @brief Unlocks the memory of the PixelMap data.
 *        This function is used with {@link OH_PixelmapNative_AccessPixels} in pairs.
 *
 * @param pixelmap The PixelMap pointer to be operated.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If invalid parameter, pixelmap is invalid.
 *         {@link IMAGE_LOCK_UNLOCK_FAILED} If memory failed to be unlocked.
 * @see OH_PixelmapNative
 * @since 15
 */
Image_ErrorCode OH_PixelmapNative_UnaccessPixels(OH_PixelmapNative *pixelmap);

/**
 * @brief Pins purgeable PixelMap memory to ensure valid pixel content and prevent reclamation during use.
 * Success means that the content is valid and protected from reclamation. Reclaimed content is rebuilt before
 * success is reported. If this call fails, do not access the unprotected pixel content.
 * Each successful Pin adds one reference. After use, the caller must release that reference with one
 * {@link OH_PixelmapNative_UnpinPurgeableMemory} call.
 * Pin/Unpin do not provide an exclusive pixel access lock and do not replace {@link OH_PixelmapNative_Release}.
 * For decoding-time association conditions, see {@link OH_DecodingOptions_SetPurgeableMode}.
 * This synchronous operation can block the UI thread during rebuilding; use it with care.
 *
 * Calling this API on a PixelMap not associated with purgeable memory, or when purgeable support is disabled, returns
 * IMAGE_UNSUPPORTED_OPERATION. Calling {@link OH_PixelmapNative_AccessPixels} or
 * {@link OH_PixelmapNative_GetNativeBuffer} permanently disables purgeable memory for the PixelMap, so subsequent Pin
 * calls return IMAGE_UNSUPPORTED_OPERATION. During a rebuild callback, the same thread must not call Pin, Unpin, or
 * DisablePurgeable on the PixelMap being rebuilt; such calls return IMAGE_UNSUPPORTED_OPERATION.
 * Other pin failures return IMAGE_PURGEABLE_PIN_FAILED.
 * When the PixelMap was decoded from a file path or file descriptor, reclaimed content may be rebuilt from the
 * source file. If that file has been modified, truncated, or become unreadable since decoding, rebuilding fails
 * with IMAGE_PURGEABLE_PIN_FAILED on every later call; release the PixelMap and decode the file again.
 *
 * @param pixelmap Input pointer to a valid, unreleased PixelMap. Must not be NULL.
 *        This function does not take ownership of or release the PixelMap.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} on success.
 *         <br>{@link IMAGE_INVALID_PARAMETER} Invalid parameter.
 *         <br>{@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation, e.g. on cross-platform.
 *         <br>{@link IMAGE_PURGEABLE_PIN_FAILED} Failed to pin purgeable PixelMap memory.
 * @see OH_PixelmapNative
 * @since 26.1.0
 */
Image_ErrorCode OH_PixelmapNative_PinPurgeableMemory(OH_PixelmapNative *pixelmap);

/**
 * @brief Unpins purgeable PixelMap memory by releasing one pin reference held by the caller.
 * Call this API after the caller stops reading or writing the pixel content.
 * This operation is synchronous.
 * Each successful call decreases the pin count by exactly one.
 * The first Unpin after decoding can release the initial reference without a preceding explicit Pin.
 * If the total count is already zero, this call fails with IMAGE_PURGEABLE_UNPIN_FAILED (7600308).
 * The count is not decremented.
 * When the pin count reaches zero, the system can reclaim pixel memory under memory pressure;
 * this does not mean that the memory will be reclaimed immediately.
 * Do not read or write unprotected pixel content. This operation does not release the PixelMap object.
 *
 * Calling this API on a PixelMap not associated with purgeable memory, or when purgeable support is disabled, returns
 * IMAGE_UNSUPPORTED_OPERATION. Calling {@link OH_PixelmapNative_AccessPixels} or
 * {@link OH_PixelmapNative_GetNativeBuffer} permanently disables purgeable memory for the PixelMap, so subsequent
 * Unpin calls return IMAGE_UNSUPPORTED_OPERATION. During a rebuild callback, the same thread must not call Pin, Unpin,
 * or DisablePurgeable on the PixelMap being rebuilt; such calls return IMAGE_UNSUPPORTED_OPERATION.
 * An invalid or zero pin count returns IMAGE_PURGEABLE_UNPIN_FAILED.
 *
 * @param pixelmap Input pointer to a valid, unreleased PixelMap. Must not be NULL.
 *        This function does not take ownership of or release the PixelMap.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} on success.
 *         <br>{@link IMAGE_INVALID_PARAMETER} Invalid parameter.
 *         <br>{@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation, e.g. on cross-platform.
 *         <br>{@link IMAGE_PURGEABLE_UNPIN_FAILED} Failed to unpin purgeable PixelMap memory.
 * @see OH_PixelmapNative
 * @since 26.1.0
 */
Image_ErrorCode OH_PixelmapNative_UnpinPurgeableMemory(OH_PixelmapNative *pixelmap);

/**
 * @brief Queries whether the PixelMap is associated with purgeable memory and outputs the result in isPurgeable.
 * On IMAGE_SUCCESS, isPurgeable is true for an associated PixelMap, regardless of the pin count or whether
 * the pixel content has been reclaimed. It is also true while the content is being rebuilt.
 * It is false for a PixelMap not associated with purgeable memory, or when purgeable support is disabled.
 * This query does not acquire a pin, rebuild content, or report whether reclamation has occurred.
 * The result only describes the association at the time of the query and does not replace a Pin call.
 *
 * Failure to query the association status returns IMAGE_PURGEABLE_QUERY_FAILED.
 *
 * @param pixelmap Input pointer to a valid, unreleased PixelMap. Must not be NULL.
 *        This function does not take ownership of or release the PixelMap.
 * @param isPurgeable Output pointer to a caller-provided writable bool. Must not be NULL.
 *        Use the output only when IMAGE_SUCCESS is returned: true for an associated PixelMap;
 *        false for a PixelMap not associated with purgeable memory, or when the feature is disabled.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} on success.
 *         <br>{@link IMAGE_INVALID_PARAMETER} Invalid parameter.
 *         <br>{@link IMAGE_PURGEABLE_QUERY_FAILED} Failed to query the purgeable association status of the PixelMap.
 * @since 26.1.0
 */
Image_ErrorCode OH_PixelmapNative_IsPurgeable(OH_PixelmapNative *pixelmap, bool *isPurgeable);

/**
 * @brief Disables the PixelMap's purgeable association, converts pixel memory to non-purgeable memory,
 * and releases the resources used for rebuilding.
 * Pixel content is restored as needed. The caller does not need to Pin first or release existing pin references.
 * This operation does not release the PixelMap object or its pixel memory.
 * After successful disabling, this PixelMap cannot be re-associated with purgeable memory.
 * A query through {@link OH_PixelmapNative_IsPurgeable} outputs false, and Pin or Unpin returns
 * IMAGE_UNSUPPORTED_OPERATION. Calling this API on a PixelMap not associated with purgeable memory returns
 * IMAGE_SUCCESS.
 * The PixelMap must still be released through {@link OH_PixelmapNative_Release} when no longer needed.
 * This synchronous operation can block the UI thread during restoration; use it with care.
 *
 * During a rebuild callback, the same thread must not call Pin, Unpin, or DisablePurgeable on the PixelMap
 * being rebuilt; such calls return IMAGE_UNSUPPORTED_OPERATION.
 * If the internal Pin or pixel restoration fails, this API returns IMAGE_PURGEABLE_PIN_FAILED (7600307).
 * The purgeable association and rebuilding resources are retained, allowing the caller to retry. A retry cannot
 * succeed when rebuilding depends on a source file that has been modified, truncated, or become unreadable since
 * decoding; in that case, release the PixelMap and decode the file again.
 *
 * @param pixelmap Input pointer to a valid, unreleased PixelMap. Must not be NULL.
 *        This function does not take ownership of or release the PixelMap.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} on success.
 *         <br>{@link IMAGE_INVALID_PARAMETER} Invalid parameter.
 *         <br>{@link IMAGE_UNSUPPORTED_OPERATION} Unsupported operation, e.g. on cross-platform.
 *         <br>{@link IMAGE_PURGEABLE_PIN_FAILED} Failed to pin purgeable PixelMap memory.
 * @since 26.1.0
 */
Image_ErrorCode OH_PixelmapNative_DisablePurgeable(OH_PixelmapNative *pixelmap);

/**
 * @brief Gets the unique ID of a PixelMap.
 *
 * @param pixelmap The PixelMap to retrieve the unique ID.
 * @param uniqueId The resulting unique ID.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. pixelmap or uniqueId is incorrect.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_GetUniqueId(OH_PixelmapNative *pixelmap, uint32_t *uniqueId);

/**
 * @brief Checks whether the PixelMap has been released. If so, then any method call that accesses the object's internal
 * data will fail.
 *
 * @param pixelmap The PixelMap to check.
 * @param released Whether the PixelMap has been released.
 * @return Function result code:
 *         {@link IMAGE_SUCCESS} If the operation is successful.
 *         {@link IMAGE_BAD_PARAMETER} If any parameter is invalid, e.g. pixelmap or released is incorrect.
 * @see OH_PixelmapNative
 * @since 22
 */
Image_ErrorCode OH_PixelmapNative_IsReleased(OH_PixelmapNative *pixelmap, bool *released);
#endif

#ifdef __cplusplus
};
#endif
/** @} */
#endif // INTERFACES_KITS_NATIVE_INCLUDE_IMAGE_PIXELMAP_NATIVE_H
