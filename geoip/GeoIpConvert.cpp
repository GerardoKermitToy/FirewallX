#include "GeoIpConvert.h"
#include "GeoIpFormat.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace GeoIpConvert {
namespace {

// Порядок кодов задан форматом GeoIP Legacy, а не алфавитом ISO 3166.
// Справочник: https://github.com/maxmind/geoip-api-c/blob/master/libGeoIP/GeoIP.c
constexpr const char* CountryCodes[] = {
    "", "AP", "EU", "AD", "AE", "AF", "AG", "AI", "AL", "AM", "CW", "AO",
    "AQ", "AR", "AS", "AT", "AU", "AW", "AZ", "BA", "BB", "BD", "BE", "BF",
    "BG", "BH", "BI", "BJ", "BM", "BN", "BO", "BR", "BS", "BT", "BV", "BW",
    "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM",
    "CN", "CO", "CR", "CU", "CV", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
    "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK",
    "FM", "FO", "FR", "SX", "GA", "GB", "GD", "GE", "GF", "GH", "GI", "GL",
    "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IN", "IO", "IQ", "IR", "IS",
    "IT", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR",
    "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU",
    "LV", "LY", "MA", "MC", "MD", "MG", "MH", "MK", "ML", "MM", "MN", "MO",
    "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM",
    "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT",
    "PW", "PY", "QA", "RE", "RO", "RU", "RW", "SA", "SB", "SC", "SD", "SE",
    "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "ST", "SV",
    "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TM", "TN", "TO",
    "TL", "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ",
    "VA", "VC", "VE", "VG", "VI", "VN", "VU", "WF", "WS", "YE", "YT", "RS",
    "ZA", "ZM", "ME", "ZW", "A1", "A2", "O1", "AX", "GG", "IM", "JE", "BL",
    "MF", "BQ", "SS", "O1"
};
static_assert(std::size(CountryCodes) == 256);
constexpr uint32_t CountryBegin = 0xffff00;

uint32_t ReadLittle(const uint8_t* p, unsigned bytes) {
    uint32_t value = 0;
    for (unsigned i = 0; i < bytes; ++i) value |= static_cast<uint32_t>(p[i]) << (i * 8);
    return value;
}

class LegacyTree {
public:
    LegacyTree(const std::filesystem::path& path, unsigned expectedType, bool country)
        : country_(country), width_((expectedType == 5 || expectedType == 23) ? 4u : 3u) {
        std::ifstream file(path, std::ios::binary | std::ios::ate);
        if (!file) throw std::runtime_error("Cannot open " + path.filename().string());
        const auto length = file.tellg();
        if (length < 7 || static_cast<uint64_t>(length) > std::numeric_limits<uint32_t>::max())
            throw std::runtime_error("Invalid size: " + path.filename().string());
        bytes_.resize(static_cast<size_t>(length));
        file.seekg(0);
        if (!file.read(reinterpret_cast<char*>(bytes_.data()), static_cast<std::streamsize>(bytes_.size())))
            throw std::runtime_error("Cannot read " + path.filename().string());

        // Служебный маркер GeoIP Legacy находится среди последних 20 байтов.
        const size_t first = bytes_.size() > 20 ? bytes_.size() - 20 : 0;
        size_t marker = bytes_.size() - 7;
        while (marker > first && !(bytes_[marker] == 255 && bytes_[marker + 1] == 255 &&
                                    bytes_[marker + 2] == 255)) --marker;
        if (bytes_[marker] != 255 || bytes_[marker + 1] != 255 || bytes_[marker + 2] != 255 ||
            bytes_[marker + 3] != expectedType)
            throw std::runtime_error("Wrong GeoIP Legacy database type: " + path.filename().string());
        nodeCount_ = ReadLittle(bytes_.data() + marker + 4, 3);
        const uint64_t treeBytes = static_cast<uint64_t>(nodeCount_) * 2 * width_;
        if (!nodeCount_ || treeBytes > marker)
            throw std::runtime_error("Invalid GeoIP Legacy tree: " + path.filename().string());
        treeEnd_ = static_cast<size_t>(treeBytes);
        dataEnd_ = marker;
        leafBase_ = country_ ? CountryBegin : nodeCount_;
    }

    bool IsLeaf(uint32_t node) const { return node >= leafBase_; }

    std::array<uint32_t, 2> Children(uint32_t node) const {
        if (node >= nodeCount_) throw std::runtime_error("Invalid GeoIP Legacy node");
        const size_t offset = static_cast<size_t>(node) * 2 * width_;
        return { ReadLittle(bytes_.data() + offset, width_),
                 ReadLittle(bytes_.data() + offset + width_, width_) };
    }

    std::string_view Country(uint32_t node) const {
        if (!country_ || node < CountryBegin || node - CountryBegin >= std::size(CountryCodes))
            throw std::runtime_error("Invalid GeoIP Legacy country code");
        return CountryCodes[node - CountryBegin];
    }

    std::string_view Text(uint32_t node) const {
        if (country_ || node < leafBase_) throw std::runtime_error("Invalid GeoIP Legacy record");
        if (node == leafBase_) return {};
        const uint64_t offset = static_cast<uint64_t>(node) +
            static_cast<uint64_t>(2 * width_ - 1) * nodeCount_;
        if (offset < treeEnd_ || offset >= dataEnd_) throw std::runtime_error("Invalid GeoIP Legacy record offset");
        const char* start = reinterpret_cast<const char*>(bytes_.data() + static_cast<size_t>(offset));
        const size_t remaining = dataEnd_ - static_cast<size_t>(offset);
        const auto end = static_cast<const char*>(std::memchr(start, 0, remaining));
        if (!end || static_cast<size_t>(end - start) > GeoIpFormat::MaxTextBytes)
            throw std::runtime_error("Invalid GeoIP Legacy record text");
        return { start, static_cast<size_t>(end - start) };
    }

private:
    std::vector<uint8_t> bytes_;
    bool country_;
    unsigned width_;
    uint32_t nodeCount_ = 0;
    uint32_t leafBase_ = 0;
    size_t treeEnd_ = 0;
    size_t dataEnd_ = 0;
};

class Builder {
public:
    Builder(const std::filesystem::path& dir, uint32_t version, bool useDbip)
        : version_(version), ipSize_(version == 4 ? 4u : 16u),
          country_(dir / (version == 4 ? (useDbip ? L"dbip4.dat" : L"GeoIP.dat")
                                       : (useDbip ? L"dbip6.dat" : L"GeoIPv6.dat")),
                   version == 4 ? 1 : 12, true),
          asn_(dir / (version == 4 ? L"GeoIPASNum.dat" : L"GeoIPASNumv6.dat"), version == 4 ? 9 : 21, false),
          organization_(dir / (version == 4 ? L"GeoIPOrg.dat" : L"GeoIPOrgv6.dat"), version == 4 ? 5 : 23, false) {
        strings_.push_back(0);
        offsets_.emplace(std::string(), 0);
    }

    void Build() { Visit({ 0, 0, 0 }, 0); }

    void Save(const std::filesystem::path& directory) const {
        const size_t stride = ipSize_ + 4;
        const size_t count = entries_.size() / stride;
        if (!count || count > UINT32_MAX || strings_.size() > UINT32_MAX)
            throw std::runtime_error("Converted database is too large or empty");

        std::vector<uint8_t> index(GeoIpFormat::IndexSize);
        std::array<uint8_t, 16> boundary{};
        size_t current = 0;
        for (uint32_t prefix = 0; prefix < 65536; ++prefix) {
            boundary[0] = static_cast<uint8_t>(prefix >> 8);
            boundary[1] = static_cast<uint8_t>(prefix);
            while (current + 1 < count &&
                   std::memcmp(entries_.data() + (current + 1) * stride, boundary.data(), ipSize_) <= 0)
                ++current;
            GeoIpFormat::Write32(index.data() + static_cast<size_t>(prefix) * 4, static_cast<uint32_t>(current));
        }
        GeoIpFormat::Write32(index.data() + 65536u * 4, static_cast<uint32_t>(count - 1));

        std::array<uint8_t, GeoIpFormat::HeaderSize> header{};
        std::memcpy(header.data(), GeoIpFormat::Magic, sizeof(GeoIpFormat::Magic));
        GeoIpFormat::Write32(header.data() + 8, GeoIpFormat::Version);
        GeoIpFormat::Write32(header.data() + 12, version_);
        GeoIpFormat::Write32(header.data() + 16, static_cast<uint32_t>(count));
        GeoIpFormat::Write32(header.data() + 20, static_cast<uint32_t>(strings_.size()));
        GeoIpFormat::Write32(header.data() + 24, GeoIpFormat::IndexCount);

        const auto absoluteDir = std::filesystem::absolute(directory);
        wchar_t temporary[MAX_PATH]{};
        if (!GetTempFileNameW(absoluteDir.c_str(), L"fxg", 0, temporary))
            throw std::runtime_error("Cannot create temporary output file");
        const std::filesystem::path tempPath(temporary);
        try {
            std::ofstream output(tempPath, std::ios::binary | std::ios::trunc);
            if (!output) throw std::runtime_error("Cannot open temporary output file");
            const auto write = [&output](const auto& data) {
                output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
            };
            write(header); write(index); write(entries_); write(strings_);
            output.close();
            if (!output) throw std::runtime_error("Cannot write converted database");
            const auto target = absoluteDir / (version_ == 4 ? L"geoipv4.bin" : L"geoipv6.bin");
            if (!MoveFileExW(tempPath.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                throw std::runtime_error("Cannot replace converted database (Windows error " +
                                         std::to_string(GetLastError()) + "); close programs using it");
        } catch (...) {
            std::error_code ignored;
            std::filesystem::remove(tempPath, ignored);
            throw;
        }
    }

private:
    void Visit(const std::array<uint32_t, 3>& nodes, size_t bit) {
        const bool c = country_.IsLeaf(nodes[0]);
        const bool a = asn_.IsLeaf(nodes[1]);
        const bool o = organization_.IsLeaf(nodes[2]);
        if (c && a && o) { Emit(nodes); return; }
        if (bit >= ipSize_ * 8) throw std::runtime_error("GeoIP Legacy tree exceeds IP address length");
        const auto cn = c ? std::array<uint32_t, 2>{ nodes[0], nodes[0] } : country_.Children(nodes[0]);
        const auto an = a ? std::array<uint32_t, 2>{ nodes[1], nodes[1] } : asn_.Children(nodes[1]);
        const auto on = o ? std::array<uint32_t, 2>{ nodes[2], nodes[2] } : organization_.Children(nodes[2]);
        Visit({ cn[0], an[0], on[0] }, bit + 1);
        const uint8_t mask = static_cast<uint8_t>(0x80u >> (bit % 8));
        address_[bit / 8] |= mask;
        Visit({ cn[1], an[1], on[1] }, bit + 1);
        address_[bit / 8] &= static_cast<uint8_t>(~mask);
    }

    void Emit(const std::array<uint32_t, 3>& nodes) {
        std::string text;
        const auto append = [&text](std::string_view part) {
            if (part.empty()) return;
            if (!text.empty()) text += ", ";
            text.append(part);
        };
        append(country_.Country(nodes[0]));
        auto asn = asn_.Text(nodes[1]);
        if (!asn.empty()) {
            if (asn.size() < 3 || asn[0] != 'A' || asn[1] != 'S' || asn[2] < '0' || asn[2] > '9')
                throw std::runtime_error("Invalid autonomous system number");
            size_t end = 2;
            while (end < asn.size() && asn[end] >= '0' && asn[end] <= '9') ++end;
            append(asn.substr(0, end));
        }
        append(organization_.Text(nodes[2]));
        if (text.size() > GeoIpFormat::MaxTextBytes)
            throw std::runtime_error("Converted GeoIP text is too long");
        auto found = offsets_.find(text);
        uint32_t offset = 0;
        if (found == offsets_.end()) {
            if (!text.empty() && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                                      static_cast<int>(text.size()), nullptr, 0))
                throw std::runtime_error("GeoIP text is not valid UTF-8");
            if (strings_.size() + text.size() + 1 > UINT32_MAX)
                throw std::runtime_error("Converted GeoIP text table is too large");
            offset = static_cast<uint32_t>(strings_.size());
            strings_.insert(strings_.end(), text.begin(), text.end());
            strings_.push_back(0);
            offsets_.emplace(std::move(text), offset);
        } else {
            offset = found->second;
        }
        if (havePrevious_ && previous_ == offset) return;
        if (entries_.size() / (ipSize_ + 4) >= UINT32_MAX)
            throw std::runtime_error("Too many GeoIP ranges");
        entries_.insert(entries_.end(), address_.begin(), address_.begin() + ipSize_);
        const size_t pos = entries_.size();
        entries_.resize(pos + 4);
        GeoIpFormat::Write32(entries_.data() + pos, offset);
        previous_ = offset;
        havePrevious_ = true;
    }

    uint32_t version_;
    size_t ipSize_;
    LegacyTree country_, asn_, organization_;
    std::array<uint8_t, 16> address_{};
    std::vector<uint8_t> entries_, strings_;
    std::unordered_map<std::string, uint32_t> offsets_;
    uint32_t previous_ = 0;
    bool havePrevious_ = false;
};
} // namespace

void Convert(const std::filesystem::path& directory, uint32_t ipVersion, bool useDbip) {
    if (ipVersion != 4 && ipVersion != 6) throw std::invalid_argument("Expected IPv4 or IPv6");
    Builder builder(directory, ipVersion, useDbip);
    builder.Build();
    builder.Save(directory);
}
} // namespace GeoIpConvert
