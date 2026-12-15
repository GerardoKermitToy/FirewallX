#pragma once
#include "RuleTemplate.h"

namespace TemplateEditor {
// Редактирование не изменяет существующие правила; сохранение сразу обновляет каталог.
void Run(HWND owner, HINSTANCE instance);
bool CreateFromRules(HWND owner, HINSTANCE instance, const std::wstring& appPath,
                     const std::wstring& appName, std::span<const Rule> rules);
} // namespace TemplateEditor
