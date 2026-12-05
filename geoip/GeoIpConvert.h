#pragma once

#include <cstdint>
#include <filesystem>

namespace GeoIpConvert {
// При ошибке выдаёт исключение; существующая выходная база не заменяется.
void Convert(const std::filesystem::path& directory, uint32_t ipVersion, bool useDbip = false);
}
