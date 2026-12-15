#pragma once

#include "../RulePresets.h"

// Проверяет выбор корней без подключения дополнительных дисков и изменения профиля.
namespace RuleGeneratorProbe {
std::vector<std::wstring> SearchPatterns(const RulePresets::SearchLocation& location,
                                        const std::vector<std::wstring>& folders,
                                        uint32_t systemDrive, uint32_t localDrives,
                                        uint32_t fixedDrives);
}
