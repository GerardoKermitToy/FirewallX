#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

// Формат общих бинарных баз конвертера и приложения; все числа little-endian.
namespace GeoIpFormat {
inline constexpr uint8_t Magic[8] = { 'F', 'X', 'G', 'E', 'O', 'I', 'P', 0 };
inline constexpr uint32_t Version = 1;
inline constexpr size_t HeaderSize = 32;
inline constexpr uint32_t IndexCount = 65537;
inline constexpr size_t IndexSize = static_cast<size_t>(IndexCount) * 4;
inline constexpr size_t MaxTextBytes = 4096;

inline uint32_t Read32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void Write32(uint8_t* p, uint32_t value) {
    p[0] = static_cast<uint8_t>(value);
    p[1] = static_cast<uint8_t>(value >> 8);
    p[2] = static_cast<uint8_t>(value >> 16);
    p[3] = static_cast<uint8_t>(value >> 24);
}
} // namespace GeoIpFormat
