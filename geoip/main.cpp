#include "GeoIpConvert.h"

#include <windows.h>

#include <filesystem>
#include <iostream>
#include <iterator>
#include <string_view>

int wmain(int argc, wchar_t** argv) {
    wchar_t executable[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable)));
    if (!length || length >= std::size(executable)) {
        std::cerr << "Cannot determine executable directory\n";
        return 1;
    }
    std::filesystem::path directory = std::filesystem::path(executable).parent_path();
    bool useDbip4 = false, useDbip6 = false, haveDirectory = false;
    for (int i = 1; i < argc; ++i) {
        const std::wstring_view argument(argv[i]);
        if (argument == L"--dbip4") useDbip4 = true;
        else if (argument == L"--dbip6") useDbip6 = true;
        else if (!argument.empty() && argument[0] != L'-' && !haveDirectory) {
            directory = argv[i];
            haveDirectory = true;
        } else {
            std::cerr << "Usage: geoip_converter [--dbip4] [--dbip6] [directory]\n";
            return 2;
        }
    }
    bool ok = true;
    for (unsigned version : { 4u, 6u }) {
        try {
            GeoIpConvert::Convert(directory, version, version == 4 ? useDbip4 : useDbip6);
            std::cout << "IPv" << version << ": geoipv" << version << ".bin created\n";
        } catch (const std::exception& error) {
            std::cerr << "IPv" << version << ": " << error.what() << '\n';
            ok = false;
        }
    }
    return ok ? 0 : 1;
}
