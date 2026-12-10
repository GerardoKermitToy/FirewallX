#pragma once

#include "StorageMaintenance.h"

#include <cstddef>
#include <span>
#include <utility>
#include <vector>

// Логический размер снимка точный, но небольшие колебания используют прежнюю
// ёмкость. Удалённые элементы сразу освобождают вложенные ресурсы; пустой массив
// и четырёхкратное падение размера освобождают лишнюю ёмкость.
template <class T>
class SnapshotArray {
public:
    SnapshotArray() = default;
    SnapshotArray(const SnapshotArray&) = delete;
    SnapshotArray& operator=(const SnapshotArray&) = delete;
    SnapshotArray(SnapshotArray&&) noexcept = default;
    SnapshotArray& operator=(SnapshotArray&& other) noexcept {
        if (this != &other) values_ = std::move(other.values_);
        return *this;
    }

    void reset(size_t size = 0) {
        values_.resize(size);
        TrimCapacity(values_);
    }

    void append(T value) { values_.push_back(std::move(value)); }

    // Удалённые элементы сразу освобождают вложенные ресурсы, но ёмкость
    // остаётся до reset: при последовательном заполнении она используется снова.
    void truncate(size_t size) {
        if (size < values_.size()) values_.resize(size);
    }

    size_t size() const { return values_.size(); }
    bool empty() const { return values_.empty(); }
    T* data() { return values_.data(); }
    const T* data() const { return values_.data(); }
    T& operator[](size_t index) { return values_[index]; }
    const T& operator[](size_t index) const { return values_[index]; }
    T* begin() { return data(); }
    const T* begin() const { return data(); }
    T* end() { return empty() ? data() : data() + size(); }
    const T* end() const { return empty() ? data() : data() + size(); }
    std::span<T> span() { return { data(), size() }; }
    std::span<const T> span() const { return { data(), size() }; }

private:
    std::vector<T> values_;
};
