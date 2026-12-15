#pragma once
#include "Common.h"
#include <unordered_set>

namespace DomainBlacklist {

// Индекс содержит только нормализованные ASCII-имена, включая IDN в punycode.
class Index {
public:
    // При ошибке прежний индекс сохраняется; invalidLine — номер строки с единицы.
    bool Parse(std::wstring_view text, size_t& invalidLine);
    bool Contains(std::wstring_view domain) const;

private:
    struct Hash {
        using is_transparent = void;
        size_t operator()(std::wstring_view value) const noexcept {
            return std::hash<std::wstring_view>{}(value);
        }
    };
    using Names = std::unordered_set<std::wstring, Hash, std::equal_to<>>;
    Names exact_;
    Names subdomains_;
};

std::wstring Path();
bool Enabled();
bool SetEnabled(bool enabled);
bool IsBlocked(std::wstring_view domain);

// Файл и флажок читаются при запуске, отключении GUI, уведомлении и явном действии,
// но не на пакете.
// Отсутствующий blacklist.txt равнозначен пустому списку.
// Ошибка чтения, разбора или записи не заменяет действующий индекс.
DWORD Reload(std::wstring& text, size_t& invalidLine);
DWORD Save(std::wstring_view text, size_t& invalidLine);

} // пространство имён DomainBlacklist

namespace IpBlacklist {

std::wstring Path();
bool Enabled();
bool SetEnabled(bool enabled);
bool IsBlocked(const IpAddr& address);

// Использует AddressImport и отдельные агрегированные индексы IPv4/IPv6.
// Без text файл читается без выделения памяти под текст редактора.
// Отсутствующий файл означает пустой список; ошибка сохраняет прежний индекс.
DWORD Reload(std::wstring* text = nullptr);
DWORD Save(const std::wstring& text);

} // пространство имён IpBlacklist

namespace BlacklistUpdate {

// Автосброс: одно уведомление получает либо служба, либо оконный процесс.
// Владелец закрывает дескриптор. Пользователям выдано EVENT_MODIFY_STATE без ожидания.
HANDLE CreateUpdateEvent(const wchar_t* name);
// Перечитывает включённые списки, сохраняя прежний индекс при ошибке.
// true — хотя бы один список успешно переустановлен.
bool ReloadEnabled();

} // пространство имён BlacklistUpdate
