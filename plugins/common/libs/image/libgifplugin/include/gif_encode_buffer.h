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
#ifndef GIF_ENCODE_BUFFER_H
#define GIF_ENCODE_BUFFER_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace OHOS {
namespace ImagePlugin {

// Internal move-only storage: allocation failure is reported even with -fno-exceptions.
// Assign/Append sources must not alias this buffer's storage.
template<typename T>
class GifBuffer {
public:
    GifBuffer() = default;
    GifBuffer(GifBuffer &&other) noexcept { *this = std::move(other); }
    GifBuffer &operator=(GifBuffer &&other) noexcept
    {
        if (this != &other) {
            data_ = std::move(other.data_);
            size_ = std::exchange(other.size_, 0);
            capacity_ = std::exchange(other.capacity_, 0);
        }
        return *this;
    }
    GifBuffer(const GifBuffer &) = delete;
    GifBuffer &operator=(const GifBuffer &) = delete;

    bool Resize(size_t count)
    {
        if (!Reserve(count)) {
            return false;
        }
        size_ = count;
        return true;
    }

    bool Assign(const T *source, size_t count)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Assign requires a value type");
        if ((source == nullptr && count != 0) || !Resize(count)) {
            return false;
        }
        if (count != 0) {
            std::copy_n(source, count, data_.get());
        }
        return true;
    }

    bool Append(const T *source, size_t count, size_t limit)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Append requires a value type");
        if ((source == nullptr && count != 0) || size_ > limit || count > limit - size_) {
            return false;
        }
        if (count == 0) {
            return true;
        }
        size_t required = size_ + count;
        if (required > capacity_) {
            size_t grown = capacity_ == 0 ? std::min<size_t>(16, limit) :
                capacity_ + std::min(capacity_, limit - capacity_);
            if (!Reserve(std::max(required, grown))) {
                return false;
            }
        }
        std::copy_n(source, count, data_.get() + size_);
        size_ = required;
        return true;
    }

    void Clear()
    {
        data_.reset();
        size_ = capacity_ = 0;
    }

    T *data() { return data_.get(); }
    const T *data() const { return data_.get(); }
    size_t size() const { return size_; }
    size_t capacity() const { return capacity_; }
    bool empty() const { return size_ == 0; }
    T &operator[](size_t index) { return data_[index]; }
    const T &operator[](size_t index) const { return data_[index]; }

private:
    bool Reserve(size_t count)
    {
        static_assert(std::is_nothrow_default_constructible<T>::value, "Construction must not throw");
        static_assert(std::is_nothrow_move_assignable<T>::value, "Moving must not throw");
        if (count <= capacity_) {
            return true;
        }
        if (count > std::numeric_limits<size_t>::max() / sizeof(T)) {
            return false;
        }
        // make_unique uses throwing new, which cannot report failure with -fno-exceptions.
        auto *storage = new (std::nothrow) T[count];
        std::unique_ptr<T[]> replacement(storage);
        if (replacement == nullptr) {
            return false;
        }
        for (size_t i = 0; i < size_; ++i) {
            replacement[i] = std::move(data_[i]);
        }
        data_ = std::move(replacement);
        capacity_ = count;
        return true;
    }

    std::unique_ptr<T[]> data_;
    size_t size_ = 0;
    size_t capacity_ = 0;
};

using GifByteBuffer = GifBuffer<uint8_t>;

} // namespace ImagePlugin
} // namespace OHOS
#endif // GIF_ENCODE_BUFFER_H
