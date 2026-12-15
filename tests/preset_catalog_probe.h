#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

// Снимок внутреннего каталога доступен только тестам, без счётчиков в программе.
namespace PresetCatalogProbe {
// Изолирует проверки старта, языка и редактора от обеих папок рядом с тестовым EXE.
// Пользовательская папка теста находится в defaultDirectory\user_templates.
inline thread_local const std::wstring* defaultDirectory = nullptr;
struct Snapshot {
    size_t presets = 0;
    size_t rules = 0;
    size_t ruleReferences = 0;
    size_t texts = 0;
    size_t textCharacters = 0;
    size_t localizedStrings = 0;
    size_t uniqueLocalizedStrings = 0;
    size_t locations = 0;
    std::weak_ptr<const void> lifetime;
};
Snapshot Inspect();
bool ContainsText(std::wstring_view text);
}
