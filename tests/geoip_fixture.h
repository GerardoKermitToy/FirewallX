#pragma once

#include "geoip/GeoIpFormat.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace GeoIpFixture {
using Bytes = std::vector<uint8_t>;

inline void Check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

// Независимая готовая база: первая половина адресов содержит тестовую запись.
inline Bytes Fixture(unsigned version, std::string_view text) {
    const size_t ipSize = version == 4 ? 4 : 16;
    const size_t stride = ipSize + 4;
    Bytes bytes(GeoIpFormat::HeaderSize + GeoIpFormat::IndexSize + 2 * stride + 1 + text.size() + 1);
    std::memcpy(bytes.data(), GeoIpFormat::Magic, sizeof(GeoIpFormat::Magic));
    GeoIpFormat::Write32(bytes.data() + 8, GeoIpFormat::Version);
    GeoIpFormat::Write32(bytes.data() + 12, version);
    GeoIpFormat::Write32(bytes.data() + 16, 2);
    GeoIpFormat::Write32(bytes.data() + 20, static_cast<uint32_t>(text.size() + 2));
    GeoIpFormat::Write32(bytes.data() + 24, GeoIpFormat::IndexCount);
    auto index = bytes.data() + GeoIpFormat::HeaderSize;
    for (uint32_t i = 0x8000; i < GeoIpFormat::IndexCount; ++i)
        GeoIpFormat::Write32(index + static_cast<size_t>(i) * 4, 1);
    auto entries = index + GeoIpFormat::IndexSize;
    GeoIpFormat::Write32(entries + ipSize, 1);
    entries[stride] = 0x80;
    auto strings = entries + 2 * stride;
    std::memcpy(strings + 1, text.data(), text.size());
    return bytes;
}

inline Bytes Fixture(unsigned version) {
    return Fixture(version, version == 4 ? "AU, AS13335, Cloudflare, Inc."
                                         : "CA, AS13335, Cloudflare, Inc.");
}

inline void WriteFile(const std::filesystem::path& path, const Bytes& bytes) {
    std::ofstream file(path, std::ios::binary);
    Check(static_cast<bool>(file), "cannot create fixture");
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    Check(static_cast<bool>(file), "cannot write fixture");
}

inline void PutLittle(Bytes& bytes, uint32_t value, unsigned width) {
    for (unsigned i = 0; i < width; ++i) bytes.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

// Два узла с различными ветвями, совпадающие с реальным форматом Legacy.
inline Bytes LegacyFixture(unsigned version, unsigned kind, unsigned firstCountry = 16) {
    constexpr uint32_t countryBase = 0xffff00;
    constexpr uint32_t nodes = 2;
    const bool country = kind == 0;
    const unsigned width = kind == 2 ? 4 : 3;
    const unsigned type = country ? (version == 4 ? 1u : 12u)
                                  : kind == 1 ? (version == 4 ? 9u : 21u)
                                              : (version == 4 ? 5u : 23u);
    Bytes data{0};
    const auto add = [&data](const char* text) {
        const uint32_t offset = static_cast<uint32_t>(data.size());
        data.insert(data.end(), text, text + std::strlen(text) + 1);
        return nodes + offset;
    };
    uint32_t first = 0, second = 0;
    if (!country) {
        first = add(kind == 1 ? "AS13335 Cloudflare, Inc." : "Cloudflare, Inc.");
        second = add(kind == 1 ? "AS15169 Google LLC" : "Google LLC");
    }
    Bytes bytes;
    if (country) {
        PutLittle(bytes, countryBase + firstCountry, width);
        PutLittle(bytes, 1, width);
        PutLittle(bytes, countryBase + 225, width);
        PutLittle(bytes, countryBase, width);
    } else {
        PutLittle(bytes, 1, width);
        PutLittle(bytes, nodes, width);
        PutLittle(bytes, first, width);
        PutLittle(bytes, second, width);
        bytes.insert(bytes.end(), data.begin(), data.end());
    }
    bytes.insert(bytes.end(), { 255, 255, 255, static_cast<uint8_t>(type) });
    PutLittle(bytes, nodes, 3);
    return bytes;
}

inline void WriteLegacy(const std::filesystem::path& dir, unsigned version) {
    WriteFile(dir / (version == 4 ? L"GeoIP.dat" : L"GeoIPv6.dat"), LegacyFixture(version, 0));
    WriteFile(dir / (version == 4 ? L"dbip4.dat" : L"dbip6.dat"), LegacyFixture(version, 0, 38));
    WriteFile(dir / (version == 4 ? L"GeoIPASNum.dat" : L"GeoIPASNumv6.dat"), LegacyFixture(version, 1));
    WriteFile(dir / (version == 4 ? L"GeoIPOrg.dat" : L"GeoIPOrgv6.dat"), LegacyFixture(version, 2));
}

struct FixtureDir {
    std::filesystem::path path;
    FixtureDir() {
        const auto base = std::filesystem::temp_directory_path();
        for (unsigned i = 0; i < 100; ++i) {
            path = base / (L"firewallx-geoip-" + std::to_wstring(GetCurrentProcessId()) +
                           L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(i));
            if (std::filesystem::create_directory(path)) return;
        }
        throw std::runtime_error("cannot create temporary fixture directory");
    }
    ~FixtureDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};
} // namespace GeoIpFixture
