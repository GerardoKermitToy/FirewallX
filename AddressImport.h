#pragma once
#include "Rules.h"
#include <string>
#include <string_view>
#include <vector>

namespace AddressImport {

// Первое корректное выражение в каждой физической строке. Пересечения и соседние
// адреса/подсети агрегируются в минимальное CIDR-покрытие, отсортированное по IP.
// Повреждённый посторонний текст служит разделителем, а не склеивается с адресом.
std::vector<AddrItem> Parse(std::string_view bytes);

// При ошибке выходной список не меняется; пустой файл даёт пустой список.
DWORD LoadFile(const std::wstring& path, std::vector<AddrItem>& out);

}
