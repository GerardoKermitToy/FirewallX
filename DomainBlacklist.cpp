#include "DomainBlacklist.h"
#include "AddressImport.h"
#include "Settings.h"
#include <algorithm>
#include <atomic>
#include <climits>
#include <mutex>
#include <shared_mutex>
#include <sddl.h>
#include <winnls.h>

namespace {

// ASCII обрабатывается без системного преобразования и выделения памяти.
size_t Normalize(std::wstring_view domain, std::array<wchar_t, 256>& out) {
    if (domain.empty() || domain.size() > static_cast<size_t>(INT_MAX)) return 0;
    size_t length = 0;
    const bool ascii = std::all_of(domain.begin(), domain.end(),
                                  [](wchar_t c) { return c < 128; });
    if (ascii) {
        if (domain.size() > out.size()) return 0;
        length = domain.size();
        std::copy(domain.begin(), domain.end(), out.begin());
    } else {
        const int result = IdnToAscii(IDN_USE_STD3_ASCII_RULES, domain.data(),
            static_cast<int>(domain.size()), out.data(), static_cast<int>(out.size()));
        if (result <= 0) return 0;
        length = static_cast<size_t>(result);
    }
    // Полное DNS-имя с завершающей точкой совпадает с обычной записью.
    if (length && out[length - 1] == L'.') --length;
    if (!length || length > 253) return 0;
    size_t labelLength = 0;
    for (size_t i = 0; i < length; ++i) {
        wchar_t& c = out[i];
        if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        if (c == L'.') {
            if (!labelLength || out[i - 1] == L'-') return 0;
            labelLength = 0;
        } else {
            if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'-') ||
                (!labelLength && c == L'-') || ++labelLength > 63) return 0;
        }
    }
    return labelLength && out[length - 1] != L'-' ? length : 0;
}

enum class Encoding { Utf8, Utf8Bom, Utf16Le, Utf16Be };

DWORD ReadText(const std::wstring& path, std::wstring& text, Encoding& encoding) {
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) {
            text.clear();
            encoding = Encoding::Utf8;
            return ERROR_SUCCESS;
        }
        return error;
    }
    LARGE_INTEGER size{};
    DWORD error = ERROR_SUCCESS;
    if (!GetFileSizeEx(file, &size)) error = GetLastError();
    else if (size.QuadPart > INT_MAX) error = ERROR_FILE_TOO_LARGE;
    std::string bytes;
    if (error == ERROR_SUCCESS) {
        bytes.resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr))
            error = GetLastError();
        else if (read != bytes.size()) error = ERROR_HANDLE_EOF;
    }
    CloseHandle(file);
    if (error != ERROR_SUCCESS) return error;

    encoding = Encoding::Utf8;
    if (bytes.starts_with("\xFF\xFE") || bytes.starts_with("\xFE\xFF")) {
        if (bytes.size() % 2) return ERROR_NO_UNICODE_TRANSLATION;
        encoding = bytes[0] == '\xFF' ? Encoding::Utf16Le : Encoding::Utf16Be;
        text.resize((bytes.size() - 2) / 2);
        for (size_t i = 0; i < text.size(); ++i) {
            const auto a = static_cast<unsigned char>(bytes[2 + i * 2]);
            const auto b = static_cast<unsigned char>(bytes[3 + i * 2]);
            text[i] = static_cast<wchar_t>(encoding == Encoding::Utf16Le
                ? a | (b << 8) : (a << 8) | b);
        }
    } else {
        std::string_view utf8(bytes);
        if (utf8.starts_with("\xEF\xBB\xBF")) {
            encoding = Encoding::Utf8Bom;
            utf8.remove_prefix(3);
        }
        text.clear();
        if (!utf8.empty()) {
            const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            if (!length) return GetLastError();
            text.resize(static_cast<size_t>(length));
            if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                    static_cast<int>(utf8.size()), text.data(), length)) return GetLastError();
        }
    }
    // EDIT не может показать встроенный NUL; не допускаем незаметного усечения файла.
    if (text.find(L'\0') != std::wstring::npos) return ERROR_BAD_FORMAT;
    return ERROR_SUCCESS;
}

DWORD WriteText(const std::wstring& path, std::wstring_view text, Encoding encoding) {
    if (text.size() > static_cast<size_t>(INT_MAX)) return ERROR_FILE_TOO_LARGE;
    std::string bytes;
    if (encoding == Encoding::Utf16Le || encoding == Encoding::Utf16Be) {
        bytes = encoding == Encoding::Utf16Le ? "\xFF\xFE" : "\xFE\xFF";
        bytes.reserve(2 + text.size() * 2);
        for (wchar_t c : text) {
            bytes.push_back(static_cast<char>(encoding == Encoding::Utf16Le ? c & 255 : c >> 8));
            bytes.push_back(static_cast<char>(encoding == Encoding::Utf16Le ? c >> 8 : c & 255));
        }
    } else {
        if (encoding == Encoding::Utf8Bom) bytes = "\xEF\xBB\xBF";
        if (!text.empty()) {
            const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
            if (!length) return GetLastError();
            const size_t offset = bytes.size();
            bytes.resize(offset + static_cast<size_t>(length));
            if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
                    static_cast<int>(text.size()), bytes.data() + offset, length,
                    nullptr, nullptr)) return GetLastError();
        }
    }
    if (bytes.size() > MAXDWORD) return ERROR_FILE_TOO_LARGE;

    // Замена через временный файл не оставит усечённый список при ошибке записи.
    wchar_t temporary[MAX_PATH]{};
    if (!GetTempFileNameW(ModuleDir().c_str(), L"blk", 0, temporary)) return GetLastError();
    const HANDLE file = CreateFileW(temporary, GENERIC_WRITE, 0, nullptr,
        TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD error = ERROR_SUCCESS;
    if (file == INVALID_HANDLE_VALUE) error = GetLastError();
    else {
        DWORD written = 0;
        if (!WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr))
            error = GetLastError();
        else if (written != bytes.size()) error = ERROR_WRITE_FAULT;
        if (error == ERROR_SUCCESS && !FlushFileBuffers(file)) error = GetLastError();
        CloseHandle(file);
    }
    if (error == ERROR_SUCCESS && !MoveFileExW(temporary, path.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) error = GetLastError();
    if (error != ERROR_SUCCESS) DeleteFileW(temporary);
    return error;
}

} // безымянное пространство имён

namespace DomainBlacklist {
namespace {

struct Runtime {
    std::shared_mutex mutex;
    Index index;
    Encoding encoding = Encoding::Utf8;
    std::atomic<bool> enabled{ Settings::GetBool(Settings::Key::kDomainBlacklistEnabled, false) };
};

Runtime& State() {
    static Runtime state;
    return state;
}

} // безымянное пространство имён

bool Index::Parse(std::wstring_view text, size_t& invalidLine) {
    Index next;
    invalidLine = 0;
    size_t lineNumber = 0;
    while (!text.empty()) {
        ++lineNumber;
        const size_t end = text.find(L'\n');
        std::wstring_view line = text.substr(0, end);
        text = end == text.npos ? std::wstring_view{} : text.substr(end + 1);
        if (lineNumber == 1 && !line.empty() && line.front() == L'﻿') line.remove_prefix(1);
        line = line.substr(0, line.find(L'#'));
        const size_t first = line.find_first_not_of(L" \t\r");
        if (first == line.npos) continue;
        line = line.substr(first, line.find_last_not_of(L" \t\r") - first + 1);
        const bool wildcard = line.starts_with(L"*.");
        if (wildcard) line.remove_prefix(2);
        std::array<wchar_t, 256> normalized{};
        const size_t length = Normalize(line, normalized);
        if (!length) {
            invalidLine = lineNumber;
            return false;
        }
        (wildcard ? next.subdomains_ : next.exact_).emplace(normalized.data(), length);
    }
    *this = std::move(next);
    return true;
}

bool Index::Contains(std::wstring_view domain) const {
    if (exact_.empty() && subdomains_.empty()) return false;
    std::array<wchar_t, 256> normalized{};
    const size_t length = Normalize(domain, normalized);
    if (!length) return false;
    std::wstring_view name(normalized.data(), length);
    if (exact_.contains(name)) return true;
    // Маска *.example.com не совпадает с самим example.com. Проверяем только
    // суффиксы после точки, без перебора записей списка и временных строк.
    if (!subdomains_.empty()) {
        for (size_t dot = name.find(L'.'); dot != name.npos; dot = name.find(L'.')) {
            name.remove_prefix(dot + 1);
            if (subdomains_.contains(name)) return true;
        }
    }
    return false;
}

std::wstring Path() { return ModuleDirFile(L"blacklist.txt"); }

bool Enabled() { return State().enabled.load(std::memory_order_relaxed); }

bool SetEnabled(bool enabled) {
    if (!Settings::SetBool(Settings::Key::kDomainBlacklistEnabled, enabled)) return false;
    State().enabled.store(enabled, std::memory_order_relaxed);
    return true;
}

bool IsBlocked(std::wstring_view domain) {
    auto& state = State();
    if (!state.enabled.load(std::memory_order_relaxed)) return false;
    std::shared_lock lock(state.mutex);
    return state.index.Contains(domain);
}

DWORD Reload(std::wstring& text, size_t& invalidLine) {
    auto& state = State();
    // В службе флажок мог измениться в другом процессе, пока был подключён GUI.
    state.enabled.store(Settings::GetBool(Settings::Key::kDomainBlacklistEnabled, false),
                        std::memory_order_relaxed);
    invalidLine = 0;
    std::wstring loaded;
    Encoding encoding;
    const DWORD error = ReadText(Path(), loaded, encoding);
    if (error != ERROR_SUCCESS) return error;
    Index next;
    // Даже ошибочный список нужен редактору, чтобы пользователь мог его исправить.
    text = std::move(loaded);
    const bool valid = next.Parse(text, invalidLine);
    std::unique_lock lock(state.mutex);
    state.encoding = encoding;
    if (valid) state.index = std::move(next);
    return valid ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

DWORD Save(std::wstring_view text, size_t& invalidLine) {
    Index next;
    if (!next.Parse(text, invalidLine)) return ERROR_INVALID_DATA;
    auto& state = State();
    Encoding encoding;
    {
        std::shared_lock lock(state.mutex);
        encoding = state.encoding;
    }
    const DWORD error = WriteText(Path(), text, encoding);
    if (error == ERROR_SUCCESS) {
        std::unique_lock lock(state.mutex);
        state.index = std::move(next);
    }
    return error;
}

} // пространство имён DomainBlacklist

namespace IpBlacklist {
namespace {

struct Index {
    std::vector<AddrItem> ipv4, ipv6;

    explicit Index(std::vector<AddrItem> items = {}) {
        // Парсер уже объединил пересечения и соседние подсети и упорядочил семьи.
        const auto first6 = std::partition_point(items.begin(), items.end(),
            [](const AddrItem& item) { return item.addr.family == AF_INET; });
        ipv6.assign(first6, items.end());
        items.erase(first6, items.end());
        items.shrink_to_fit();
        ipv4 = std::move(items);
    }

    bool Contains(const IpAddr& address) const {
        if (address.family != AF_INET && address.family != AF_INET6) return false;
        const auto& items = address.family == AF_INET6 ? ipv6 : ipv4;
        return !items.empty() && RuleStore::MatchAddrs(items, address, true);
    }
};

struct Runtime {
    std::shared_mutex mutex;
    Index index;
    Encoding encoding = Encoding::Utf8;
    std::atomic<bool> enabled{ Settings::GetBool(Settings::Key::kIpBlacklistEnabled, false) };
};

Runtime& State() {
    static Runtime state;
    return state;
}

} // безымянное пространство имён

std::wstring Path() { return ModuleDirFile(L"blacklist_ip.txt"); }

bool Enabled() { return State().enabled.load(std::memory_order_relaxed); }

bool SetEnabled(bool enabled) {
    if (!Settings::SetBool(Settings::Key::kIpBlacklistEnabled, enabled)) return false;
    State().enabled.store(enabled, std::memory_order_relaxed);
    return true;
}

bool IsBlocked(const IpAddr& address) {
    auto& state = State();
    if (!state.enabled.load(std::memory_order_relaxed)) return false;
    std::shared_lock lock(state.mutex);
    return state.index.Contains(address);
}

DWORD Reload(std::wstring* text) {
    auto& state = State();
    state.enabled.store(Settings::GetBool(Settings::Key::kIpBlacklistEnabled, false),
                        std::memory_order_relaxed);
    std::vector<AddrItem> items;
    Encoding encoding = Encoding::Utf8;
    std::wstring loaded;
    if (text) {
        const DWORD error = ReadText(Path(), loaded, encoding);
        if (error != ERROR_SUCCESS) return error;
        items = AddressImport::Parse(WideToUtf8(loaded));
    } else {
        const DWORD error = AddressImport::LoadFile(Path(), items);
        if (error != ERROR_SUCCESS && error != ERROR_FILE_NOT_FOUND) return error;
    }
    Index next(std::move(items));
    {
        std::unique_lock lock(state.mutex);
        state.index = std::move(next);
        if (text) state.encoding = encoding;
    }
    if (text) *text = std::move(loaded);
    return ERROR_SUCCESS;
}

DWORD Save(const std::wstring& text) {
    Index next(AddressImport::Parse(WideToUtf8(text)));
    auto& state = State();
    Encoding encoding;
    {
        std::shared_lock lock(state.mutex);
        encoding = state.encoding;
    }
    const DWORD error = WriteText(Path(), text, encoding);
    if (error == ERROR_SUCCESS) {
        std::unique_lock lock(state.mutex);
        state.index = std::move(next);
    }
    return error;
}

} // пространство имён IpBlacklist

namespace BlacklistUpdate {

HANDLE CreateUpdateEvent(const wchar_t* name) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    // BU получает только EVENT_MODIFY_STATE, без SYNCHRONIZE и изменения DACL.
    // Средний integrity level разрешает сигнал от обычного неповышенного процесса,
    // даже если объект первым создала служба с маркером System.
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0002;;;BU)S:(ML;;NW;;;ME)",
            SDDL_REVISION_1, &descriptor, nullptr)) return nullptr;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    const HANDLE event = CreateEventExW(&security, name, 0,
                                      SYNCHRONIZE | EVENT_MODIFY_STATE);
    const DWORD error = event ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    SetLastError(error);
    return event;
}

bool ReloadEnabled() {
    bool reloaded = false;
    if (DomainBlacklist::Enabled()) {
        std::wstring text;
        size_t invalidLine = 0;
        reloaded = DomainBlacklist::Reload(text, invalidLine) == ERROR_SUCCESS;
    }
    if (IpBlacklist::Enabled()) {
        const DWORD error = IpBlacklist::Reload();
        reloaded = error == ERROR_SUCCESS || reloaded;
    }
    return reloaded;
}

} // пространство имён BlacklistUpdate
