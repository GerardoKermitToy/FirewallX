#include "GeoIp.h"
#include "geoip/GeoIpFormat.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace {

// Один разбор числового префикса для UTF-8 базы и UTF-16 отображаемой записи.
// rest остаётся без страны, чтобы подсказка и каталог не копировали её текст.
template<class Char>
GeoIp::Attributes ParseAttributes(std::basic_string_view<Char>& rest) {
    GeoIp::Attributes result;
    if (rest.size() >= 2 && (rest.size() == 2 ||
        (rest.size() >= 4 && rest[2] == ',' && rest[3] == ' '))) {
        const bool iso = rest[0] >= 'A' && rest[0] <= 'Z' && rest[1] >= 'A' && rest[1] <= 'Z';
        const bool special = (rest[0] == 'A' && (rest[1] == '1' || rest[1] == '2')) ||
                             (rest[0] == 'O' && rest[1] == '1');
        if (iso) result.country = static_cast<uint16_t>((rest[0] << 8) | rest[1]);
        if (iso || special) rest.remove_prefix(std::min(size_t{4}, rest.size()));
    }
    if (rest.size() < 2 || rest[0] != 'A' || rest[1] != 'S') return result;
    size_t end = 2;
    uint32_t number = 0;
    while (end < rest.size() && rest[end] >= '0' && rest[end] <= '9') {
        const uint32_t digit = static_cast<uint32_t>(rest[end] - '0');
        if (number > (UINT32_MAX - digit) / 10) return result;
        number = number * 10 + digit;
        ++end;
    }
    if (number && (end == rest.size() ||
        (rest.size() - end >= 2 && rest[end] == ',' && rest[end + 1] == ' '))) result.asn = number;
    return result;
}

bool AppendUtf8(std::wstring& result, std::string_view text) {
    if (text.empty()) return true;
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0);
    if (!count) return false;
    const size_t start = result.size();
    result.resize(start + static_cast<size_t>(count));
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                            result.data() + start, count) == count) return true;
    result.resize(start);
    return false;
}

class MappedGeoDb {
public:
    MappedGeoDb() = default;
    ~MappedGeoDb() { Close(); }
    MappedGeoDb(const MappedGeoDb&) = delete;
    MappedGeoDb& operator=(const MappedGeoDb&) = delete;

    bool Open(const std::wstring& path, uint32_t version) {
        Close();
        // Файл может быть заменён, но не усечён во время чтения отображения.
        file_ = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS, nullptr);
        if (file_ == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER length{};
        if (!GetFileSizeEx(file_, &length) || length.QuadPart <= 0 ||
            static_cast<uint64_t>(length.QuadPart) > std::numeric_limits<size_t>::max()) {
            Close();
            return false;
        }
        size_ = static_cast<size_t>(length.QuadPart);
        mapping_ = CreateFileMappingW(file_, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!mapping_) { Close(); return false; }
        bytes_ = static_cast<const uint8_t*>(MapViewOfFile(mapping_, FILE_MAP_READ, 0, 0, 0));
        if (!bytes_ || !ReadHeader(version)) { Close(); return false; }
        return true;
    }

    bool isOpen() const { return bytes_ != nullptr; }

    std::wstring Lookup(const IpAddr& address) const {
        return TextAt(OffsetAt(address));
    }

    std::vector<uint16_t> Countries() const {
        std::array<bool, 26 * 26> present{};
        ForEachRecord([&](GeoIp::Attributes fields, std::string_view) {
            if (fields.country) present[((fields.country >> 8) - 'A') * 26 +
                                       (fields.country & 0xff) - 'A'] = true;
        });
        std::vector<uint16_t> result;
        for (size_t i = 0; i < present.size(); ++i)
            if (present[i]) result.push_back(static_cast<uint16_t>((('A' + i / 26) << 8) | ('A' + i % 26)));
        return result;
    }

    std::vector<GeoIp::Choice> AutonomousSystems() const {
        // Во время обхода держим только ссылки в отображение файла. UTF-16 создаём
        // один раз для каждого ASN, сразу в окончательной подписи окна выбора.
        std::unordered_map<uint32_t, std::string_view> systems;
        ForEachRecord([&](GeoIp::Attributes fields, std::string_view rest) {
            if (!fields.asn) return;
            const size_t separator = rest.find(',');
            const auto organization = separator == std::string_view::npos
                ? std::string_view{} : rest.substr(separator + 2);
            auto [entry, added] = systems.try_emplace(fields.asn, organization);
            if (!added && entry->second.empty()) entry->second = organization;
        });
        std::vector<GeoIp::Choice> result;
        result.reserve(systems.size());
        for (const auto& [number, organization] : systems) {
            std::wstring text = L"AS" + std::to_wstring(number);
            if (!organization.empty()) {
                text += L" — ";
                AppendUtf8(text, organization);
            }
            result.push_back({std::move(text), number});
        }
        std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return a.value < b.value; });
        return result;
    }

    GeoIp::Attributes AttributesAt(const IpAddr& address) const {
        auto text = RawTextAt(OffsetAt(address));
        if (text.empty() || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                                static_cast<int>(text.size()), nullptr, 0)) return {};
        return ParseAttributes(text);
    }

private:
    uint32_t OffsetAt(const IpAddr& address) const {
        if (!bytes_) return 0;
        const uint32_t prefix = (static_cast<uint32_t>(address.b[0]) << 8) | address.b[1];
        const uint32_t first = GeoIpFormat::Read32(index_ + static_cast<size_t>(prefix) * 4);
        const uint32_t last = GeoIpFormat::Read32(index_ + static_cast<size_t>(prefix + 1) * 4);
        if (first > last || last >= count_) return 0;

        // Индекс /16 ограничивает двоичный поиск соседними диапазонами.
        size_t begin = first, end = static_cast<size_t>(last) + 1;
        while (begin < end) {
            const size_t middle = begin + (end - begin) / 2;
            const auto entry = entries_ + middle * stride_;
            if (std::memcmp(entry, address.b, ipSize_) <= 0) begin = middle + 1;
            else end = middle;
        }
        if (begin == first) return 0;
        return GeoIpFormat::Read32(entries_ + (begin - 1) * stride_ + ipSize_);
    }

    std::string_view RawTextAt(uint32_t offset) const {
        if (!bytes_ || offset >= stringsSize_) return {};
        const char* text = reinterpret_cast<const char*>(strings_ + offset);
        const size_t available = std::min(static_cast<size_t>(stringsSize_ - offset),
                                          GeoIpFormat::MaxTextBytes + 1);
        const auto terminator = static_cast<const char*>(std::memchr(text, 0, available));
        return terminator ? std::string_view(text, static_cast<size_t>(terminator - text)) : std::string_view{};
    }

    std::wstring TextAt(uint32_t offset) const {
        std::wstring result;
        AppendUtf8(result, RawTextAt(offset));
        return result;
    }

    template<class Visitor>
    void ForEachRecord(Visitor&& visit) const {
        if (!bytes_) return;
        // Бит на смещение заменяет хэш-таблицу строк. Временная память освобождается
        // после обхода; неиспользуемые строки файла в каталог не попадают.
        std::vector<uint8_t> seen((static_cast<size_t>(stringsSize_) + 7) / 8);
        for (uint32_t i = 0; i < count_; ++i) {
            const uint32_t offset = GeoIpFormat::Read32(entries_ + static_cast<size_t>(i) * stride_ + ipSize_);
            if (offset >= stringsSize_) continue;
            const uint8_t mask = static_cast<uint8_t>(1u << (offset & 7));
            if (seen[offset / 8] & mask) continue;
            seen[offset / 8] |= mask;
            auto text = RawTextAt(offset);
            if (text.empty() || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                                    static_cast<int>(text.size()), nullptr, 0)) continue;
            const auto fields = ParseAttributes(text);
            visit(fields, text);
        }
    }

    bool ReadHeader(uint32_t version) {
        if (size_ < GeoIpFormat::HeaderSize ||
            std::memcmp(bytes_, GeoIpFormat::Magic, sizeof(GeoIpFormat::Magic)) != 0 ||
            GeoIpFormat::Read32(bytes_ + 8) != GeoIpFormat::Version ||
            GeoIpFormat::Read32(bytes_ + 12) != version ||
            GeoIpFormat::Read32(bytes_ + 24) != GeoIpFormat::IndexCount ||
            GeoIpFormat::Read32(bytes_ + 28) != 0) return false;
        count_ = GeoIpFormat::Read32(bytes_ + 16);
        stringsSize_ = GeoIpFormat::Read32(bytes_ + 20);
        ipSize_ = version == 4 ? 4 : 16;
        stride_ = ipSize_ + 4;
        if (!count_ || !stringsSize_) return false;
        const uint64_t expected = GeoIpFormat::HeaderSize + GeoIpFormat::IndexSize +
            static_cast<uint64_t>(count_) * stride_ + stringsSize_;
        if (expected != size_) return false;
        index_ = bytes_ + GeoIpFormat::HeaderSize;
        entries_ = index_ + GeoIpFormat::IndexSize;
        strings_ = entries_ + static_cast<size_t>(count_) * stride_;
        const std::array<uint8_t, 16> zero{};
        return GeoIpFormat::Read32(index_) == 0 &&
               GeoIpFormat::Read32(index_ + 65536u * 4) == count_ - 1 &&
               std::memcmp(entries_, zero.data(), ipSize_) == 0 && strings_[0] == 0;
    }

    void Close() {
        if (bytes_) UnmapViewOfFile(bytes_);
        if (mapping_) CloseHandle(mapping_);
        if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
        bytes_ = nullptr; mapping_ = nullptr; file_ = INVALID_HANDLE_VALUE;
        index_ = nullptr; entries_ = nullptr; strings_ = nullptr;
        size_ = 0; count_ = 0; stringsSize_ = 0; ipSize_ = 0; stride_ = 0;
    }

    HANDLE file_ = INVALID_HANDLE_VALUE;
    HANDLE mapping_ = nullptr;
    const uint8_t* bytes_ = nullptr;
    const uint8_t* index_ = nullptr;
    const uint8_t* entries_ = nullptr;
    const uint8_t* strings_ = nullptr;
    size_t size_ = 0;
    uint32_t count_ = 0;
    uint32_t stringsSize_ = 0;
    size_t ipSize_ = 0;
    size_t stride_ = 0;
};

struct IpHash {
    size_t operator()(const IpAddr& address) const noexcept {
        uint64_t hash = 1469598103934665603ull;
        for (size_t i = 0; i < address.len(); ++i) { hash ^= address.b[i]; hash *= 1099511628211ull; }
        return static_cast<size_t>(hash ^ address.family);
    }
};

IpAddr Normalize(const IpAddr& address) {
    static constexpr uint8_t mappedPrefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (address.family == AF_INET6 && std::memcmp(address.b, mappedPrefix, sizeof(mappedPrefix)) == 0)
        return IpAddr::Raw4(address.b + sizeof(mappedPrefix));
    return address;
}

} // namespace

struct GeoIp::State {
    MappedGeoDb v4, v6;
    std::unordered_map<IpAddr, std::weak_ptr<const Record>, IpHash> cache;
};

GeoIp::Record::Record(std::wstring value) : text(std::move(value)) {
    std::wstring_view rest(text);
    const auto fields = ParseAttributes(rest);
    country = fields.country;
    asn = fields.asn;
    details = rest;
    if (asn) {
        const size_t separator = details.find(L',');
        if (separator != std::wstring::npos) details.replace(separator, 2, L"\n");
    }
}

GeoIp::GeoIp() = default;
GeoIp::~GeoIp() = default;

GeoIp& GeoIp::Shared() {
    static GeoIp database;
    static std::once_flag once;
    std::call_once(once, [&] {
        std::wstring path(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (!length || length >= path.size()) return;
        path.resize(length);
        const size_t slash = path.find_last_of(L"\\/");
        if (slash == std::wstring::npos) return;
        path.resize(slash + 1);
        database.OpenDirectory(path + L"geoip");
    });
    return database;
}

std::wstring GeoIp::CountryCode(uint16_t country) {
    return {static_cast<wchar_t>(country >> 8), static_cast<wchar_t>(country & 0xff)};
}

bool GeoIp::OpenDirectory(std::wstring_view directory) {
    auto state = std::make_shared<State>();
    std::wstring base(directory);
    if (!base.empty() && base.back() != L'\\' && base.back() != L'/') base += L'\\';
    state->v4.Open(base + L"geoipv4.bin", 4);
    state->v6.Open(base + L"geoipv6.bin", 6);
    if (!state->v4.isOpen() && !state->v6.isOpen()) {
        state_.reset();
        return false;
    }
    state_ = std::move(state);
    return true;
}

bool GeoIp::available() const { return state_ != nullptr; }

bool GeoIp::available(uint16_t family) const {
    return state_ && ((family == AF_INET && state_->v4.isOpen()) ||
                      (family == AF_INET6 && state_->v6.isOpen()));
}

std::vector<uint16_t> GeoIp::Countries(uint16_t family) const {
    if (!available(family)) return {};
    return (family == AF_INET ? state_->v4 : state_->v6).Countries();
}

std::vector<GeoIp::Choice> GeoIp::AutonomousSystems(uint16_t family) const {
    if (!available(family)) return {};
    return (family == AF_INET ? state_->v4 : state_->v6).AutonomousSystems();
}

GeoIp::Attributes GeoIp::AttributesAt(const IpAddr& address) const {
    // В правилах семейство строгое: IPv4-mapped IPv6 не подменяет IPv4-условие.
    if (!available(address.family)) return {};
    return (address.family == AF_INET ? state_->v4 : state_->v6).AttributesAt(address);
}

GeoIp::Text GeoIp::Lookup(const IpAddr& input) {
    if (!state_ || (input.family != AF_INET && input.family != AF_INET6)) return {};
    const IpAddr address = Normalize(input);
    const auto found = state_->cache.find(address);
    if (found != state_->cache.end()) {
        if (auto value = found->second.lock()) return value;
    }
    const auto& db = address.family == AF_INET ? state_->v4 : state_->v6;
    const std::weak_ptr<State> owner = state_;
    Text value(new Record(db.Lookup(address)), [owner, address](const Record* record) {
        delete record;
        if (const auto state = owner.lock()) state->cache.erase(address);
    });
    state_->cache[address] = value;
    return value;
}

size_t GeoIp::cacheSize() const { return state_ ? state_->cache.size() : 0; }
