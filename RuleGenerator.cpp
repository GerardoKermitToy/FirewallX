#include "RuleGenerator.h"
#include "RulePresets.h"
#include "ServiceInfo.h"
#include "SystemInfo.h"

#include <shlobj.h>
#include <shlwapi.h>
#include <winsvc.h>

#include <algorithm>
#include <map>
#include <memory>
#include <unordered_map>
#include <unordered_set>

#ifdef FIREWALLX_TEST_VERDICTS
#include "tests/rule_generator_probe.h"
#endif

namespace RuleGenerator {
namespace {

std::wstring Expand(const std::wstring& value) {
    if (value.empty()) return {};
    const DWORD size = ExpandEnvironmentStringsW(value.c_str(), nullptr, 0);
    if (!size || size > 32768) return {};
    std::wstring result(size, L'\0');
    if (!ExpandEnvironmentStringsW(value.c_str(), result.data(), size)) return {};
    result.resize(size - 1);
    return result;
}

std::wstring FullPath(std::wstring path) {
    if (path.empty() || PathIsRelativeW(path.c_str())) return {};
    const DWORD size = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (!size || size > 32768) return {};
    std::wstring full(size, L'\0');
    const DWORD length = GetFullPathNameW(path.c_str(), size, full.data(), nullptr);
    if (!length || length >= size) return {};
    full.resize(length);
    const DWORD longSize = GetLongPathNameW(full.c_str(), nullptr, 0);
    if (longSize && longSize <= 32768) {
        std::wstring longPath(longSize, L'\0');
        const DWORD n = GetLongPathNameW(full.c_str(), longPath.data(), longSize);
        if (n && n < longSize) {
            longPath.resize(n);
            full = std::move(longPath);
        }
    }
    return full;
}

std::wstring FileName(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

bool IsFile(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring RegistryString(HKEY root, const std::wstring& key, const wchar_t* name,
                            REGSAM view = 0, LONG* result = nullptr) {
    HKEY handle = nullptr;
    LONG status = RegOpenKeyExW(root, key.c_str(), 0, KEY_QUERY_VALUE | view, &handle);
    if (status != ERROR_SUCCESS) {
        if (result) *result = status;
        return {};
    }
    DWORD type = 0, bytes = 0;
    status = RegQueryValueExW(handle, name, nullptr, &type, nullptr, &bytes);
    std::wstring value;
    if (status == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) &&
        bytes >= sizeof(wchar_t) && bytes <= 65536 && bytes % sizeof(wchar_t) == 0) {
        value.resize(bytes / sizeof(wchar_t) + 1, L'\0');
        status = RegQueryValueExW(handle, name, nullptr, &type,
                                  reinterpret_cast<BYTE*>(value.data()), &bytes);
        if (status == ERROR_SUCCESS) value.resize(wcsnlen_s(value.c_str(), value.size()));
        else value.clear();
    }
    RegCloseKey(handle);
    if (result) *result = status;
    return Expand(value);
}

// Для SCM не угадываем путь с незакавыченными пробелами: CreateProcess может
// выбрать другой исполняемый файл, и правило было бы привязано не к службе.
std::wstring ServiceImage(std::wstring command) {
    command = Expand(command);
    const size_t start = command.find_first_not_of(L" \t");
    if (start == std::wstring::npos) return {};
    if (command[start] == L'"') {
        const size_t end = command.find(L'"', start + 1);
        if (end == std::wstring::npos) return {};
        return FullPath(command.substr(start + 1, end - start - 1));
    }
    const size_t end = command.find_first_of(L" \t", start);
    return FullPath(command.substr(start, end - start));
}

std::wstring KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR value = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &value))) return {};
    std::wstring result(value);
    CoTaskMemFree(value);
    return result;
}

uint32_t DriveBit(std::wstring_view path) {
    if (path.size() < 3 || path[1] != L':' || (path[2] != L'\\' && path[2] != L'/')) return 0;
    const wchar_t letter = path[0] >= L'a' && path[0] <= L'z' ? path[0] - L'a' + L'A' : path[0];
    return letter >= L'A' && letter <= L'Z' ? 1u << (letter - L'A') : 0;
}

std::vector<std::wstring> DiscoveryFolders(RulePresets::SearchRoot root, const std::wstring& windows) {
    using enum RulePresets::SearchRoot;
    switch (root) {
    case ProgramFiles: return {KnownFolder(FOLDERID_ProgramFiles), KnownFolder(FOLDERID_ProgramFilesX86)};
    case CommonProgramFiles: return {KnownFolder(FOLDERID_ProgramFilesCommon), KnownFolder(FOLDERID_ProgramFilesCommonX86)};
    case LocalAppData: return {KnownFolder(FOLDERID_LocalAppData)};
    case RoamingAppData: return {KnownFolder(FOLDERID_RoamingAppData)};
    case ProgramData: return {KnownFolder(FOLDERID_ProgramData)};
    case Windows: return {windows};
    case UserProfile: return {KnownFolder(FOLDERID_Profile)};
    case Public: return {KnownFolder(FOLDERID_Public)};
    case Desktop: return {KnownFolder(FOLDERID_Desktop)};
    case Documents: return {KnownFolder(FOLDERID_Documents)};
    case Downloads: return {KnownFolder(FOLDERID_Downloads)};
    // Буква заменяется на каждый выбранный диск; путь относительно его корня.
    case DriveRoot: return {L"A:\\"};
    }
    return {};
}

std::vector<std::wstring> SearchPatterns(const RulePresets::SearchLocation& location,
                                        const std::vector<std::wstring>& folders,
                                        uint32_t systemDrive, uint32_t localDrives,
                                        uint32_t fixedDrives) {
    uint32_t drives = location.drives;
    if (drives & RulePresets::SearchFixedDrives) drives |= fixedDrives;
    drives &= localDrives;
    const uint32_t mirrorDrives = drives;
    if (location.drives & RulePresets::SearchSystemDrive) drives |= systemDrive & localDrives;
    std::vector<std::wstring> result;
    // Буквы и fixed разрешают искать каталоги установки на других дисках.
    // system и пользовательские папки сохраняют поиск по настоящему расположению.
    using enum RulePresets::SearchRoot;
    const bool mirror = location.root == ProgramFiles || location.root == CommonProgramFiles || location.root == ProgramData;
    for (unsigned drive = 0; drive < 26; ++drive) {
        const uint32_t bit = 1u << drive;
        if (!(drives & bit)) continue;
        for (const auto& folder : folders) {
            const uint32_t source = DriveBit(folder);
            if (!source || (location.root != DriveRoot && !(source & bit) && !(mirror && (mirrorDrives & bit)))) continue;
            std::wstring pattern = folder;
            std::replace(pattern.begin(), pattern.end(), L'/', L'\\');
            pattern[0] = static_cast<wchar_t>(L'A' + drive);
            if (pattern.back() != L'\\') pattern += L'\\';
            pattern += location.pattern;
            if (std::none_of(result.begin(), result.end(), [&](const auto& existing) {
                return EqualNoCase(existing, pattern);
            })) result.push_back(std::move(pattern));
        }
    }
    return result;
}

// Разворачивает только явно заданные компоненты с масками, не рекурсивно
// обходит произвольные каталоги и никогда не следует вглубь дерева диска.
void ExpandPattern(const std::wstring& pattern, const std::atomic_bool& cancel,
                   const std::function<bool(const std::wstring&)>& safeDirectory,
                   const std::function<void(const std::wstring&)>& found) {
    if (cancel.load(std::memory_order_relaxed)) return;
    const size_t wildcard = pattern.find_first_of(L"*?");
    const size_t parent = pattern.find_last_of(L"\\/", wildcard);
    if (parent == std::wstring::npos || !safeDirectory(pattern.substr(0, parent))) return;
    if (wildcard == std::wstring::npos) {
        const DWORD attributes = GetFileAttributesW(pattern.c_str());
        if (attributes != INVALID_FILE_ATTRIBUTES &&
            !(attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) found(pattern);
        return;
    }
    const size_t slash = pattern.find_first_of(L"\\/", wildcard);
    const std::wstring part = pattern.substr(0, slash);
    WIN32_FIND_DATAW data{};
    HANDLE search = FindFirstFileW(part.c_str(), &data);
    if (search == INVALID_HANDLE_VALUE) return;
    const size_t base = part.find_last_of(L"\\/");
    const std::wstring prefix = base == std::wstring::npos ? L"" : part.substr(0, base + 1);
    do {
        if (cancel.load(std::memory_order_relaxed)) break;
        if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) continue;
        const std::wstring next = prefix + data.cFileName;
        if (slash == std::wstring::npos) {
            if (!(data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
                found(next);
        } else if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ExpandPattern(next + pattern.substr(slash), cancel, safeDirectory, found);
        }
    } while (FindNextFileW(search, &data));
    FindClose(search);
}

void DiscoverServices(std::vector<ServiceCandidate>& out, const std::atomic_bool& cancel) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return;
    for (const ServiceEntry& entry : ServiceInfo::All(true)) {
        if (cancel.load(std::memory_order_relaxed)) break;
        if (!RulePresets::MayUseService({}, entry.name)) continue;
        SC_HANDLE service = OpenServiceW(manager, entry.name.c_str(), SERVICE_QUERY_CONFIG);
        if (!service) continue;
        DWORD bytes = 0;
        QueryServiceConfigW(service, nullptr, 0, &bytes);
        std::vector<BYTE> buffer(bytes);
        const bool ok = bytes && QueryServiceConfigW(service,
            reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data()), bytes, &bytes);
        CloseServiceHandle(service);
        if (!ok) continue;
        const auto* config = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(buffer.data());
        const std::wstring image = ServiceImage(config->lpBinaryPathName ? config->lpBinaryPathName : L"");
        if (image.empty() || !RulePresets::MayUseService(FileName(image), entry.name)) continue;
        const std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + entry.name;
        std::wstring dll = ReadServiceDll(HKEY_LOCAL_MACHINE, key);
        const bool hasDll = !dll.empty();
        if (dll.size() >= 2 && dll.front() == L'"' && dll.back() == L'"')
            dll = dll.substr(1, dll.size() - 2);
        dll = FullPath(dll);
        // Для разделяемого процесса без доступной DLL нельзя подтвердить
        // подпись самой службы по одной только подписи её хост-процесса.
        if (((config->dwServiceType & SERVICE_WIN32_SHARE_PROCESS) ||
             RulePresets::RequiresServiceDll(FileName(image), entry.name) || hasDll) && dll.empty()) continue;
        out.push_back({entry, image, dll});
    }
    CloseServiceHandle(manager);
}

} // анонимное пространство имён

std::wstring ReadServiceDll(HKEY root, const std::wstring& serviceKey) {
    const auto read = [&](const std::wstring& key, LONG& status) {
        std::wstring dll = RegistryString(root, key + L"\\Parameters", L"ServiceDll", 0, &status);
        // Не подменяем недоступное или повреждённое значение другим файлом.
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
            dll = RegistryString(root, key, L"ServiceDll", 0, &status);
        return dll;
    };
    LONG status = ERROR_SUCCESS;
    std::wstring dll = read(serviceKey, status);
    if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND) return dll;

    // Пользовательский экземпляр может наследовать DLL из базового ключа службы.
    // Одного суффикса имени недостаточно: проверяем тип экземпляра и шаблона.
    constexpr DWORD userFlags = SERVICE_USER_SERVICE | SERVICE_USERSERVICE_INSTANCE;
    DWORD type = 0, bytes = sizeof(type);
    if (RegGetValueW(root, serviceKey.c_str(), L"Type", RRF_RT_REG_DWORD, nullptr,
                     &type, &bytes) != ERROR_SUCCESS || (type & userFlags) != userFlags) return {};
    const size_t suffix = serviceKey.find_last_of(L'_');
    const size_t slash = serviceKey.find_last_of(L"\\/");
    if (suffix == std::wstring::npos || suffix + 1 == serviceKey.size() ||
        suffix <= (slash == std::wstring::npos ? 0 : slash + 1)) return {};
    const std::wstring templateKey = serviceKey.substr(0, suffix);
    bytes = sizeof(type);
    if (RegGetValueW(root, templateKey.c_str(), L"Type", RRF_RT_REG_DWORD, nullptr,
                     &type, &bytes) != ERROR_SUCCESS ||
        (type & userFlags) != SERVICE_USER_SERVICE) return {};
    return read(templateKey, status);
}

Result Scan(const std::atomic_bool& cancel, const Progress& progress) {
    if (cancel.load(std::memory_order_relaxed)) return Result{{}, {}, true};
    std::vector<std::wstring> paths;
    std::unordered_set<std::wstring> pathKeys;
    const auto add = [&](const std::wstring& raw) {
        if (RulePresets::ExcludedFromGeneration(raw)) return;
        std::wstring path = FullPath(raw);
        if (path.empty() || !IsFile(path)) return;
        if (pathKeys.insert(FoldCaseCopy(path)).second) paths.push_back(std::move(path));
    };
    const std::vector<std::wstring> executables = RulePresets::Executables();
    const std::wstring system = SystemDirectory();
    wchar_t windowsBuffer[MAX_PATH]{};
    const UINT windowsSize = GetWindowsDirectoryW(windowsBuffer, MAX_PATH);
    const std::wstring windows = windowsSize && windowsSize < MAX_PATH ? windowsBuffer : L"";
    // Список локальных носителей снимается один раз. Сеть и оптические диски
    // не просматриваются; съёмные носители доступны только по явной букве в INI.
    uint32_t localDrives = GetLogicalDrives(), fixedDrives = 0;
    for (unsigned drive = 0; drive < 26; ++drive) {
        if (cancel.load(std::memory_order_relaxed)) break;
        const uint32_t bit = 1u << drive;
        if (!(localDrives & bit)) continue;
        const wchar_t root[] = {static_cast<wchar_t>(L'A' + drive), L':', L'\\', L'\0'};
        const UINT type = GetDriveTypeW(root);
        if (type == DRIVE_FIXED) fixedDrives |= bit;
        else if (type != DRIVE_REMOVABLE) localDrives &= ~bit;
    }
    const uint32_t systemDrive = DriveBit(windows);
    std::unordered_map<std::wstring, bool> checkedDirectories;
    std::function<bool(const std::wstring&)> safeDirectory = [&](const std::wstring& input) {
        std::wstring dir = input;
        if (dir.size() == 2 && dir[1] == L':') dir.push_back(L'\\');
        if (!(DriveBit(dir) & localDrives)) return false;
        const std::wstring key = FoldCaseCopy(dir);
        const auto cached = checkedDirectories.find(key);
        if (cached != checkedDirectories.end()) return cached->second;
        bool safe = true;
        if (dir.size() > 3) {
            const size_t slash = dir.find_last_of(L"\\/");
            safe = slash != std::wstring::npos && safeDirectory(dir.substr(0, slash));
        }
        if (safe) {
            const DWORD attributes = GetFileAttributesW(dir.c_str());
            safe = attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) &&
                   !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
        }
        checkedDirectories.emplace(key, safe);
        return safe;
    };
    for (const std::wstring& name : executables) {
        if (cancel.load(std::memory_order_relaxed)) break;
        if (!system.empty()) ExpandPattern(system + name, cancel, safeDirectory, add);
        if (!windows.empty()) {
            ExpandPattern(windows + L"\\" + name, cancel, safeDirectory, add);
            ExpandPattern(windows + L"\\SysWOW64\\" + name, cancel, safeDirectory, add);
        }
        const std::wstring key = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + name;
        for (HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
            for (REGSAM view : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
                std::wstring value = RegistryString(root, key, nullptr, view);
                if (value.size() >= 2 && value.front() == L'"' && value.back() == L'"')
                    value = value.substr(1, value.size() - 2);
                if (EqualNoCase(FileName(value), name)) add(value);
            }
        }
    }

    std::map<RulePresets::SearchRoot, std::vector<std::wstring>> folders;
    std::unordered_set<std::wstring> searchedPatterns;
    for (const auto& location : RulePresets::SearchLocations()) {
        if (cancel.load(std::memory_order_relaxed)) break;
        auto [roots, inserted] = folders.try_emplace(location.root);
        if (inserted) roots->second = DiscoveryFolders(location.root, windows);
        for (const auto& pattern : SearchPatterns(location, roots->second, systemDrive, localDrives, fixedDrives)) {
            if (cancel.load(std::memory_order_relaxed)) break;
            if (searchedPatterns.insert(FoldCaseCopy(pattern)).second)
                ExpandPattern(pattern, cancel, safeDirectory, add);
        }
    }

    std::vector<ServiceCandidate> services;
    if (!cancel.load(std::memory_order_relaxed)) DiscoverServices(services, cancel);
    for (const auto& service : services) add(service.image);
    return VerifyCandidates(paths, services, cancel, progress);
}

Result VerifyCandidates(const std::vector<std::wstring>& paths,
                        const std::vector<ServiceCandidate>& services,
                        const std::atomic_bool& cancel, const Progress& progress) {
    Result result;
    std::vector<std::wstring> files;
    std::unordered_set<std::wstring> fileKeys;
    for (const auto& path : paths)
        if (!RulePresets::ExcludedFromGeneration(path) &&
            fileKeys.insert(FoldCaseCopy(path)).second) files.push_back(path);
    const size_t imageCount = files.size();
    for (const auto& service : services)
        if (!RulePresets::ExcludedFromGeneration(service.image) && !service.dll.empty() &&
            fileKeys.insert(FoldCaseCopy(service.dll)).second)
            files.push_back(service.dll);
    std::unordered_map<std::wstring, bool> trusted;
    std::unordered_set<std::wstring> availableImages;
    if (progress) progress(0, files.size());
    for (size_t i = 0; i < files.size(); ++i) {
        if (cancel.load(std::memory_order_relaxed)) break;
        const std::wstring key = FoldCaseCopy(files[i]);
        // DLL нужна и для неподписанного EXE, если шаблон разрешает такой образ.
        const bool needed = i < imageCount || std::any_of(services.begin(), services.end(),
            [&](const ServiceCandidate& service) {
                return EqualNoCase(service.dll, files[i]) &&
                    availableImages.contains(FoldCaseCopy(service.image));
            });
        bool valid = false;
        if (needed) {
            const bool verifySignature = i >= imageCount || RulePresets::RequiresSignature(FileName(files[i])) ||
                std::any_of(services.begin(), services.end(), [&](const ServiceCandidate& service) {
                    return EqualNoCase(service.dll, files[i]);
                });
            FileSignature::TrustedFile file(files[i], verifySignature);
            valid = static_cast<bool>(file);
            const bool usableImage = i < imageCount && file.available() &&
                (valid || RulePresets::CanGenerateWithoutSignature(FileName(files[i])));
            if (usableImage) availableImages.insert(key);
            if (valid || usableImage) result.files.push_back(std::move(file));
        }
        trusted.emplace(key, valid);
        if (progress) progress(i + 1, files.size());
    }
    if (cancel.load(std::memory_order_relaxed)) {
        result.cancelled = true;
        result.files.clear();
        return result;
    }
    for (const std::wstring& path : paths) {
        if (cancel.load(std::memory_order_relaxed)) {
            result.cancelled = true;
            result.rules.clear();
            result.files.clear();
            return result;
        }
        if (RulePresets::ExcludedFromGeneration(path) || !availableImages.contains(FoldCaseCopy(path))) continue;
        std::vector<ServiceEntry> verified;
        for (const auto& service : services)
            if (EqualNoCase(service.image, path) &&
                (service.dll.empty() ? !RulePresets::RequiresServiceDll(FileName(path), service.entry.name)
                                     : trusted[FoldCaseCopy(service.dll)]))
                verified.push_back(service.entry);
        auto rules = RulePresets::Generate(path, verified, trusted[FoldCaseCopy(path)]);
        result.rules.insert(result.rules.end(), std::make_move_iterator(rules.begin()),
                            std::make_move_iterator(rules.end()));
    }
    if (cancel.load(std::memory_order_relaxed)) {
        result.cancelled = true;
        result.rules.clear();
        result.files.clear();
        return result;
    }
    // Шаблоны без исполняемого файла задают возможность генерации в INI.
    auto system = RulePresets::GenerateSystem();
    result.rules.insert(result.rules.end(), std::make_move_iterator(system.begin()),
                        std::make_move_iterator(system.end()));
    return result;
}

} // namespace RuleGenerator

#ifdef FIREWALLX_TEST_VERDICTS
namespace RuleGeneratorProbe {
std::vector<std::wstring> SearchPatterns(const RulePresets::SearchLocation& location,
                                        const std::vector<std::wstring>& folders,
                                        uint32_t systemDrive, uint32_t localDrives,
                                        uint32_t fixedDrives) {
    return RuleGenerator::SearchPatterns(location, folders, systemDrive, localDrives, fixedDrives);
}
}
#endif
