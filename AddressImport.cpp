#include "AddressImport.h"
#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>

namespace {

bool IsDigit(char c) { return c >= '0' && c <= '9'; }
bool IsAlpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool IsHex(char c) { return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
bool IsSpace(char c) { return c == ' ' || c == '\t' || c == '\v' || c == '\f'; }
bool IsAtom(char c) { return IsAlpha(c) || IsDigit(c) || c == '.' || c == ':' || c == '%' || c == '_'; }

bool ParseV4(std::string_view text, IpAddr& out) {
    IpAddr address;
    size_t position = 0;
    for (unsigned octet = 0; octet < 4; ++octet) {
        const size_t begin = position;
        unsigned value = 0;
        while (position < text.size() && IsDigit(text[position])) {
            if (position - begin == 3) return false;
            // Ведущие нули не меняют основание системы счисления.
            value = value * 10 + static_cast<unsigned>(text[position++] - '0');
        }
        if (position == begin || value > 255) return false;
        address.b[octet] = static_cast<uint8_t>(value);
        if (octet < 3 && (position == text.size() || text[position++] != '.')) return false;
    }
    if (position != text.size()) return false;
    out = address;
    return true;
}

bool ParseLiteral(std::string_view text, IpAddr& out, bool allowZone = true) {
    const size_t zone = text.find('%');
    if (zone != std::string_view::npos) {
        if (!allowZone || zone + 1 == text.size()) return false;
        for (const char c : text.substr(zone + 1))
            if (!IsAlpha(c) && !IsDigit(c) && c != '_') return false;
        text = text.substr(0, zone);
        if (text.find(':') == std::string_view::npos) return false;
        // IpAddr не хранит scope: допустимый числовой/простой именованный zone
        // проверяется синтаксически и не входит в адресное условие правила.
    }
    if (text.find(':') == std::string_view::npos) return ParseV4(text, out);
    if (text.size() > 45) return false;
    for (const char c : text)
        if (!IsHex(c) && c != ':' && c != '.') return false;

    std::wstring normalized;
    normalized.reserve(45);
    const size_t dot = text.find('.');
    if (dot == std::string_view::npos) {
        for (const char c : text) normalized.push_back(static_cast<wchar_t>(c));
    } else {
        const size_t colon = text.rfind(':');
        IpAddr tail;
        if (colon == std::string_view::npos || !ParseV4(text.substr(colon + 1), tail)) return false;
        for (const char c : text.substr(0, colon + 1)) normalized.push_back(static_cast<wchar_t>(c));
        for (unsigned i = 0; i < 4; ++i) {
            if (i) normalized.push_back(L'.');
            normalized += std::to_wstring(tail.b[i]);
        }
    }
    return ParseIpAddr(normalized, out) && out.family == AF_INET6;
}

bool ParsePrefix(std::string_view text, uint16_t family, int& prefix) {
    if (text.empty()) return false;
    const int bits = family == AF_INET6 ? 128 : 32;
    if (std::all_of(text.begin(), text.end(), IsDigit)) {
        unsigned value = 0;
        for (const char c : text) {
            value = value * 10 + static_cast<unsigned>(c - '0');
            if (value > static_cast<unsigned>(bits)) return false;
        }
        prefix = static_cast<int>(value);
        return true;
    }
    IpAddr mask;
    return ParseLiteral(text, mask, false) && mask.family == family && MaskToPrefix(mask, prefix);
}

void AppendRange(IpAddr first, const IpAddr& last, std::vector<AddrItem>& out) {
    const int bits = static_cast<int>(first.len() * 8);
    for (;;) {
        int zeros = 0;
        for (int byte = static_cast<int>(first.len()) - 1; byte >= 0; --byte) {
            const uint8_t value = first.b[byte];
            if (!value) { zeros += 8; continue; }
            for (unsigned bit = 0; (value & (1u << bit)) == 0; ++bit) ++zeros;
            break;
        }
        int prefix = bits - zeros;
        IpAddr end = first;
        ApplyPrefix(end, prefix, true);
        while (end.Cmp(last) > 0) {
            end = first;
            ApplyPrefix(end, ++prefix, true);
        }
        // На каждом шаге выбирается наибольшая выровненная подсеть в остатке.
        // /0 и последний адрес семьи обрабатываются без переполнения счётчика.
        out.push_back({first, prefix});
        if (end == last) break;
        first = end;
        for (size_t byte = first.len(); byte > 0; --byte)
            if (++first.b[byte - 1] != 0) break;
    }
}

void AggregateAddresses(std::vector<AddrItem>& items) {
    const auto prefix = [](const AddrItem& item) {
        return item.prefix < 0 ? static_cast<int>(item.addr.len() * 8) : item.prefix;
    };
    // Широкая подсеть идёт раньше вложенных. Для одинаковых записей сохраняем
    // первое представление одиночного адреса: без маски либо с /32 или /128.
    std::stable_sort(items.begin(), items.end(), [&](const AddrItem& a, const AddrItem& b) {
        const int order = a.addr.Cmp(b.addr);
        return order < 0 || (order == 0 && prefix(a) < prefix(b));
    });
    size_t count = 0;
    for (const AddrItem item : items) {
        if (count && prefix(items[count - 1]) <= prefix(item) &&
            IpMatchesPrefix(item.addr, items[count - 1].addr, prefix(items[count - 1]))) continue;
        items[count++] = item;
        // Две соседние половины сворачиваются в родителя. Повторяем до упора,
        // но не объединяем через пропуски, между IP-семьями или через конец /0.
        while (count > 1) {
            auto& left = items[count - 2];
            const auto& right = items[count - 1];
            const int bits = prefix(left);
            if (!bits || bits != prefix(right) || !IpMatchesPrefix(right.addr, left.addr, bits - 1)) break;
            left.prefix = bits - 1;
            ApplyPrefix(left.addr, left.prefix, false);
            --count;
        }
    }
    items.resize(count);
}

struct Token {
    std::string_view text;
    size_t end = 0;
    bool complete = true;
    bool bracketed = false;
};

Token ReadToken(std::string_view line, size_t position) {
    Token token;
    token.bracketed = position < line.size() && line[position] == '[';
    if (token.bracketed) ++position;
    const size_t begin = position;
    if (position < line.size() && line[position] == '+') ++position;
    while (position < line.size() && IsAtom(line[position])) ++position;
    token.text = line.substr(begin, position - begin);
    if (token.bracketed) {
        token.complete = position < line.size() && line[position] == ']';
        if (token.complete) ++position;
        // Нельзя принять [::1]bad или [::1]:443 как отдельный адрес.
        if (position < line.size() && IsAtom(line[position])) {
            token.complete = false;
            while (position < line.size() && IsAtom(line[position])) ++position;
        }
    }
    token.end = position;
    return token;
}

size_t SkipSpace(std::string_view line, size_t position) {
    while (position < line.size() && IsSpace(line[position])) ++position;
    return position;
}

void ParseLine(std::string_view line, std::vector<AddrItem>& out) {
    size_t position = 0;
    while (position < line.size()) {
        if (!IsAtom(line[position]) && line[position] != '[' && line[position] != '+') {
            ++position;
            continue;
        }
        const Token left = ReadToken(line, position);
        position = left.end;
        IpAddr first, last;
        bool valid = left.complete && ParseLiteral(left.text, first);
        // Доменные подписи не поглощают следующий адрес после дефиса или /.
        // Повреждённые числовые IPv4 и IPv6 остаются единым выражением.
        const bool addressLike = valid || left.bracketed ||
            (left.text.find('.') != std::string_view::npos &&
             std::all_of(left.text.begin(), left.text.end(), [](char c) {
                 return IsDigit(c) || c == '.' || c == '+';
             })) || std::count(left.text.begin(), left.text.end(), ':') >= 2;
        if (!addressLike) continue;

        unsigned modifiers = 0;
        bool range = false;
        int prefix = -1;
        for (;;) {
            size_t next = SkipSpace(line, position);
            if (next == line.size() || (line[next] != '/' && line[next] != '-')) break;
            // Отделённый пробелом комментарий не является явным префиксом.
            if (next > position && line[next] == '/' && next + 1 < line.size() &&
                (line[next + 1] == '/' || line[next + 1] == '*')) break;
            const char kind = line[next++];
            const Token right = ReadToken(line, SkipSpace(line, next));
            position = right.end;
            if (++modifiers != 1) valid = false;
            // Даже ошибочное продолжение поглощается целиком: ни маска, ни
            // правая граница не должны затем стать самостоятельным адресом.
            if (kind == '/') {
                if (!right.complete || !ParsePrefix(right.text, first.family, prefix)) valid = false;
            } else {
                range = true;
                if (!right.complete || !ParseLiteral(right.text, last) ||
                    first.family != last.family || first.Cmp(last) > 0) valid = false;
            }
        }
        if (!valid) continue;
        if (range) {
            AppendRange(first, last, out);
        } else {
            if (prefix >= 0) ApplyPrefix(first, prefix, false);
            out.push_back({first, prefix});
        }
        return;
    }
}

enum class Encoding { Bytes, Utf16LE, Utf16BE, Utf32LE, Utf32BE };

uint32_t ReadUnit(std::string_view bytes, size_t position, unsigned width, bool bigEndian) {
    uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i) {
        const unsigned shift = (bigEndian ? width - 1 - i : i) * 8;
        value |= static_cast<uint32_t>(static_cast<unsigned char>(bytes[position + i])) << shift;
    }
    return value;
}

bool IsTextAscii(uint32_t value) {
    return (value >= 0x20 && value <= 0x7E) || value == '\t' || value == '\r' || value == '\n';
}

Encoding DetectEncoding(std::string_view bytes, size_t& position) {
    position = 0;
    const auto starts = [&](std::string_view bom) { return bytes.starts_with(bom); };
    if (starts(std::string_view("\xFF\xFE\0\0", 4))) { position = 4; return Encoding::Utf32LE; }
    if (starts(std::string_view("\0\0\xFE\xFF", 4))) { position = 4; return Encoding::Utf32BE; }
    if (starts("\xEF\xBB\xBF")) { position = 3; return Encoding::Bytes; }
    if (starts("\xFF\xFE")) { position = 2; return Encoding::Utf16LE; }
    if (starts("\xFE\xFF")) { position = 2; return Encoding::Utf16BE; }

    // Ищем устойчивые нулевые дорожки во всём буфере: длинный не-ASCII
    // комментарий в начале не должен скрыть широкую кодировку. find быстро
    // пропускает обычный однобайтовый текст без NUL; копии файла не нужны.
    for (size_t zero = bytes.find('\0'); zero != std::string_view::npos; zero = bytes.find('\0', zero + 1)) {
        const size_t start32 = zero & ~size_t{3};
        if (bytes.size() - start32 >= 8) {
            for (const bool bigEndian : {false, true}) {
                if (IsTextAscii(ReadUnit(bytes, start32, 4, bigEndian)) &&
                    IsTextAscii(ReadUnit(bytes, start32 + 4, 4, bigEndian)))
                    return bigEndian ? Encoding::Utf32BE : Encoding::Utf32LE;
            }
        }
        const size_t start16 = zero & ~size_t{1};
        if (bytes.size() - start16 < 4) continue;
        for (const bool bigEndian : {false, true}) {
            const uint32_t first = ReadUnit(bytes, start16, 2, bigEndian);
            const uint32_t second = ReadUnit(bytes, start16 + 2, 2, bigEndian);
            // Самый короткий IPv6 — «::». Для остальных фрагментов требуем
            // четыре подряд ASCII-символа, а не случайный одиночный NUL.
            if ((first == ':' && second == ':') ||
                (IsTextAscii(first) && IsTextAscii(second) && bytes.size() - start16 >= 8 &&
                 IsTextAscii(ReadUnit(bytes, start16 + 4, 2, bigEndian)) &&
                 IsTextAscii(ReadUnit(bytes, start16 + 6, 2, bigEndian))))
                return bigEndian ? Encoding::Utf16BE : Encoding::Utf16LE;
        }
    }
    return Encoding::Bytes;
}

class TextReader {
public:
    explicit TextReader(std::string_view bytes) : bytes_(bytes), encoding_(DetectEncoding(bytes, position_)) {}

    bool Next(uint32_t& value) {
        if (position_ == bytes_.size()) return false;
        if (encoding_ == Encoding::Bytes) {
            value = static_cast<unsigned char>(bytes_[position_++]);
            // В однобайтовых кодировках произвольные старшие байты являются
            // границами. Узнаваем только UTF-8 en/em dash для диапазонов.
            if (value == 0xE2 && bytes_.size() - position_ >= 2 &&
                static_cast<unsigned char>(bytes_[position_]) == 0x80 &&
                (static_cast<unsigned char>(bytes_[position_ + 1]) == 0x93 ||
                 static_cast<unsigned char>(bytes_[position_ + 1]) == 0x94)) {
                value = 0x2013;
                position_ += 2;
            }
            return true;
        }
        const unsigned width = encoding_ == Encoding::Utf16LE || encoding_ == Encoding::Utf16BE ? 2 : 4;
        const bool bigEndian = encoding_ == Encoding::Utf16BE || encoding_ == Encoding::Utf32BE;
        if (bytes_.size() - position_ < width) {
            position_ = bytes_.size();
            value = 0xFFFD;
            return true;
        }
        value = ReadUnit(bytes_, position_, width, bigEndian);
        position_ += width;
        if (width == 2 && value >= 0xD800 && value <= 0xDBFF && bytes_.size() - position_ >= 2) {
            const uint32_t low = ReadUnit(bytes_, position_, 2, bigEndian);
            if (low >= 0xDC00 && low <= 0xDFFF) {
                value = 0x10000 + ((value - 0xD800) << 10) + low - 0xDC00;
                position_ += 2;
            }
        }
        return true;
    }

private:
    std::string_view bytes_;
    size_t position_ = 0;
    Encoding encoding_;
};

class MappedFile {
public:
    ~MappedFile() {
        if (view_) UnmapViewOfFile(view_);
        if (mapping_) CloseHandle(mapping_);
        if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
    }

    DWORD Open(const std::wstring& path, std::string_view& bytes) {
        // Запрещаем изменение файла, пока его страницы используются парсером.
        file_ = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file_ == INVALID_HANDLE_VALUE) return GetLastError();
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file_, &size)) return GetLastError();
        if (size.QuadPart < 0 || static_cast<uint64_t>(size.QuadPart) > (std::numeric_limits<size_t>::max)())
            return ERROR_FILE_TOO_LARGE;
        if (!size.QuadPart) { bytes = {}; return ERROR_SUCCESS; }
        mapping_ = CreateFileMappingW(file_, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!mapping_) return GetLastError();
        view_ = MapViewOfFile(mapping_, FILE_MAP_READ, 0, 0, 0);
        if (!view_) return GetLastError();
        bytes = std::string_view(static_cast<const char*>(view_), static_cast<size_t>(size.QuadPart));
        return ERROR_SUCCESS;
    }

private:
    HANDLE file_ = INVALID_HANDLE_VALUE;
    HANDLE mapping_ = nullptr;
    const void* view_ = nullptr;
};

}

namespace AddressImport {

std::vector<AddrItem> Parse(std::string_view bytes) {
    TextReader reader(bytes);
    std::vector<AddrItem> result;
    std::string line;
    uint32_t value = 0;
    bool afterCr = false;
    while (reader.Next(value)) {
        if (value == '\r' || value == '\n') {
            if (value != '\n' || !afterCr) ParseLine(line, result);
            line.clear();
            afterCr = value == '\r';
            continue;
        }
        afterCr = false;
        if (value == 0x2013 || value == 0x2014) line.push_back('-');
        else if (value > 0 && value < 0x80) line.push_back(static_cast<char>(value));
        else line.push_back('\x01');
    }
    ParseLine(line, result);
    AggregateAddresses(result);
    return result;
}

DWORD LoadFile(const std::wstring& path, std::vector<AddrItem>& out) {
    try {
        MappedFile file;
        std::string_view bytes;
        const DWORD error = file.Open(path, bytes);
        if (error != ERROR_SUCCESS) return error;
        auto parsed = Parse(bytes);
        out.swap(parsed);
        return ERROR_SUCCESS;
    } catch (const std::bad_alloc&) {
        return ERROR_NOT_ENOUGH_MEMORY;
    } catch (const std::length_error&) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
}

}
