#pragma once
#include "RulePresets.h"
#include <map>
#include <span>

namespace RulePresets {

using TemplateFields = std::map<std::wstring, std::wstring, std::less<>>;
enum class TemplateEncoding { Utf8, Utf8Bom, Utf16Le, Utf16Be };

struct TemplateRule {
    Rule rule;
    std::wstring nameKey, originalName;
    bool bindServices = false;
};

// Полный документ живёт только в открытом редакторе. Рабочий каталог по-прежнему
// хранит лишь выбранный перевод, а не копию всех данных редактора.
struct TemplateDocument {
    TemplateFields settings, discovery;
    std::map<WORD, TemplateFields> translations;
    std::vector<TemplateRule> rules;
    std::wstring sourcePath;
    std::string originalBytes;
    TemplateEncoding encoding = TemplateEncoding::Utf8;
};

WORD TemplateLanguage();
std::wstring TemplateDirectory();
std::wstring UserTemplateDirectory();
std::wstring TemplateText(const TemplateDocument& document, std::wstring_view key, WORD language = 0);
DWORD ReadTemplate(const std::wstring& path, TemplateDocument& document);
// Проверяет весь каталог до замены файла. Ошибка не меняет ни файл, ни каталог.
// Изменённый извне исходный файл не перезаписывается. Новый файл не заменяет существующий.
DWORD SaveTemplate(const std::wstring& path, TemplateDocument& document, std::wstring* errorFile = nullptr);
// Проверяет оставшийся каталог до удаления файла. Ошибка не меняет файл и каталог.
DWORD DeleteTemplate(const std::wstring& path, std::wstring* errorFile = nullptr);
DWORD TemplateFromRules(const std::wstring& appPath, const std::wstring& title,
                       std::span<const Rule> rules, TemplateDocument& document);

} // namespace RulePresets
