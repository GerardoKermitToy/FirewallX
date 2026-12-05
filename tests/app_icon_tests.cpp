#include <windows.h>
#include <shellapi.h>
#include "resource.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {
void Check(bool value, const char* message) {
    if (!value) {
        std::cerr << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

struct IconOrder {
    bool first = true;
    bool mainFirst = false;
};

BOOL CALLBACK InspectOrder(HMODULE, LPCWSTR, LPWSTR name, LONG_PTR data) {
    auto& order = *reinterpret_cast<IconOrder*>(data);
    if (order.first) {
        order.mainFirst = IS_INTRESOURCE(name) &&
            reinterpret_cast<ULONG_PTR>(name) == IDI_ICON1;
        order.first = false;
    }
    return TRUE;
}

std::vector<DWORD> Render(HICON icon, int size, DWORD background) {
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = size;
    info.bmiHeader.biHeight = -size;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* pixels = nullptr;
    HDC dc = CreateCompatibleDC(nullptr);
    HBITMAP bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
    Check(dc && bitmap && pixels, "cannot create icon comparison bitmap");
    HGDIOBJ previous = SelectObject(dc, bitmap);
    auto* begin = static_cast<DWORD*>(pixels);
    std::fill_n(begin, size * size, background);
    Check(DrawIconEx(dc, 0, 0, icon, size, size, 0, nullptr, DI_NORMAL) != FALSE,
          "cannot render extracted icon");
    GdiFlush();
    std::vector<DWORD> result(begin, begin + size * size);
    SelectObject(dc, previous);
    DeleteObject(bitmap);
    DeleteDC(dc);
    return result;
}
} // namespace

int main() {
    IconOrder order;
    Check(EnumResourceNamesW(GetModuleHandleW(nullptr), RT_GROUP_ICON, InspectOrder,
                            reinterpret_cast<LONG_PTR>(&order)) && order.mainFirst,
          "IDI_ICON1 is not the first icon group; Explorer will display another icon");

    wchar_t path[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    Check(length && length < ARRAYSIZE(path), "cannot get executable path");
    HICON actual[2]{}, expected[2]{};
    Check(ExtractIconExW(path, 0, &actual[0], &actual[1], 1) != 0 && actual[0] && actual[1],
          "cannot extract default executable icon");
    Check(ExtractIconExW(path, -IDI_ICON1, &expected[0], &expected[1], 1) != 0 &&
          expected[0] && expected[1], "cannot extract IDI_ICON1");
    // Сравниваем оба размера на светлом и тёмном фоне, включая прозрачность.
    for (int i = 0; i < 2; ++i) {
        const int size = i ? 16 : 32;
        for (DWORD background : {0u, 0x00ffffffu})
            Check(Render(actual[i], size, background) == Render(expected[i], size, background),
                  "default executable icon does not match IDI_ICON1");
        DestroyIcon(actual[i]);
        DestroyIcon(expected[i]);
    }
    std::cout << "Default executable icon is IDI_ICON1\n";
    return EXIT_SUCCESS;
}
