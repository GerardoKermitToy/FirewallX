#include "template_editor_tests.h"
#include "../RuleTemplate.h"
#include "../TemplateEditor.h"
#include "../RuleGenerator.h"
#include "../AppRulesEditor.h"
#include "../StringRes.h"
#include "../UiKit.h"
#include "../RuleDialogs.h"
#include <filesystem>
#include <functional>
#include <commctrl.h>
#include <shlobj.h>
#include "preset_catalog_probe.h"
#include <algorithm>
#include <cstdlib>
#include <iostream>

namespace {
void RequireTemplate(bool value, const char* message) {
    if (!value) { std::cerr << message << '\n'; std::exit(EXIT_FAILURE); }
}

struct Directory {
    std::wstring path;
    Directory() {
        wchar_t folder[MAX_PATH]{}, file[MAX_PATH]{};
        RequireTemplate(GetTempPathW(MAX_PATH, folder) && GetTempFileNameW(folder, L"fxe", 0, file), "cannot create editor test directory");
        RequireTemplate(DeleteFileW(file) && CreateDirectoryW(file, nullptr), "cannot create editor test directory");
        path = file;
    }
    ~Directory() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
    std::wstring File(const wchar_t* name) const { return path + L"\\" + name; }
};

void Write(const std::wstring& path, const std::string& bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    RequireTemplate(file != INVALID_HANDLE_VALUE, "cannot open editor fixture");
    DWORD count = 0;
    const bool written = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) && count == bytes.size();
    CloseHandle(file);
    RequireTemplate(written, "cannot write editor fixture");
}

std::string ReadBytes(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    RequireTemplate(file != INVALID_HANDLE_VALUE, "cannot read saved template");
    DWORD length = GetFileSize(file, nullptr), count = 0;
    std::string bytes(length, '\0');
    const bool read = ReadFile(file, bytes.data(), length, &count, nullptr) && count == length;
    CloseHandle(file);
    RequireTemplate(read, "cannot read saved template");
    return bytes;
}

void SameRule(const Rule& a, const Rule& b) {
    RequireTemplate(a.autoName == b.autoName && a.enabled == b.enabled && a.priority == b.priority &&
        a.scope == b.scope && a.conds == b.conds && a.proto == b.proto && a.dir == b.dir &&
        a.action == b.action && a.interfaceName == b.interfaceName && a.conditionFlags == b.conditionFlags,
        "template rule properties changed on round trip");
    RequireTemplate(a.remoteAddrs == b.remoteAddrs && a.localAddrs == b.localAddrs &&
        RuleDialogs::PortsToText(a.remotePorts) == RuleDialogs::PortsToText(b.remotePorts) &&
        RuleDialogs::PortsToText(a.localPorts) == RuleDialogs::PortsToText(b.localPorts) &&
        RuleDialogs::IcmpTypesToText(a.icmpTypes) == RuleDialogs::IcmpTypesToText(b.icmpTypes),
        "template condition values changed on round trip");
    RequireTemplate(a.services.size() == b.services.size(), "template lost service condition values");
    for (size_t i = 0; i < a.services.size(); ++i)
        RequireTemplate(a.services[i].name == b.services[i].name, "template changed service names");
}

void ShippedRoundTrips() {
    Directory output;
    WIN32_FIND_DATAW entry{};
    const std::wstring folder = RulePresets::TemplateDirectory();
    HANDLE find = FindFirstFileW((folder + L"\\*.ini").c_str(), &entry);
    RequireTemplate(find != INVALID_HANDLE_VALUE, "cannot enumerate shipped templates");
    size_t count = 0;
    do {
        if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        RulePresets::TemplateDocument document;
        const auto source = folder + L"\\" + entry.cFileName;
        RequireTemplate(RulePresets::ReadTemplate(source, document) == ERROR_SUCCESS, "editor cannot read a shipped template");
        const auto expected = document;
        document.sourcePath.clear();
        RequireTemplate(RulePresets::SaveTemplate(output.File(entry.cFileName), document) == ERROR_SUCCESS,
            "editor cannot save a shipped template");
        RequireTemplate(document.translations == expected.translations && document.discovery == expected.discovery &&
            document.rules.size() == expected.rules.size(), "editor lost translations, discovery or rules");
        for (const auto& [key, value] : expected.settings)
            RequireTemplate(document.settings.at(key) == value, "editor changed a template setting");
        for (size_t i = 0; i < document.rules.size(); ++i) {
            SameRule(expected.rules[i].rule, document.rules[i].rule);
            RequireTemplate(expected.rules[i].bindServices == document.rules[i].bindServices &&
                expected.rules[i].nameKey == document.rules[i].nameKey, "editor changed service binding or caption keys");
        }
        ++count;
    } while (FindNextFileW(find, &entry));
    FindClose(find);
    RequireTemplate(count > 20, "too few templates exercised by editor");
    std::cout << "Template editor round-tripped " << count << " shipped templates\n";
}

std::wstring KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR value = nullptr;
    RequireTemplate(SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &value)),
        "cannot resolve a discovery test folder");
    std::wstring path(value);
    CoTaskMemFree(value);
    while (path.size() > 3 && path.back() == L'\\') path.pop_back();
    return path;
}

void ApplicationDiscoveryPaths() {
    Rule rule;
    rule.appName = L"Discovery test"; rule.autoName = true;
    const auto from = [&](const std::wstring& path) {
        rule.appPath = path;
        RulePresets::TemplateDocument document;
        RequireTemplate(RulePresets::TemplateFromRules(path, rule.appName, std::span(&rule, 1), document) == ERROR_SUCCESS,
            "cannot create discovery path fixture");
        return document;
    };
    const auto windows = KnownFolder(FOLDERID_Windows);
    const auto systemDrive = FoldCaseCopy(windows.substr(0, 2));
    const auto check = [&](const std::wstring& path, const wchar_t* key, const std::wstring& relative) {
        const auto document = from(path);
        const size_t offset = path.starts_with(L"\\\\?\\") ? 4 : 0;
        const auto drive = FoldCaseCopy(path.substr(offset, 2));
        const auto selectedDrive = drive == systemDrive ? L"system" : drive;
        RequireTemplate(document.discovery == RulePresets::TemplateFields{{L"drives", selectedDrive}, {key, relative}} &&
            document.settings.at(L"executables") == L"sample.exe",
            "template discovery did not select the most specific folder and relative path");
    };
    const struct { const KNOWNFOLDERID* id; const wchar_t* key; bool mirror = false; } roots[] = {
        {&FOLDERID_ProgramFiles, L"programfiles", true}, {&FOLDERID_ProgramFilesX86, L"programfiles", true},
        {&FOLDERID_ProgramFilesCommon, L"commonprogramfiles", true},
        {&FOLDERID_ProgramFilesCommonX86, L"commonprogramfiles", true},
        {&FOLDERID_LocalAppData, L"localappdata"}, {&FOLDERID_RoamingAppData, L"roamingappdata"},
        {&FOLDERID_ProgramData, L"programdata", true}, {&FOLDERID_Windows, L"windows"},
        {&FOLDERID_Profile, L"userprofile"}, {&FOLDERID_Public, L"public"},
        {&FOLDERID_Desktop, L"desktop"}, {&FOLDERID_Documents, L"documents"},
        {&FOLDERID_Downloads, L"downloads"}
    };
    const std::wstring relative = L"Template path test\\sample.exe";
    for (const auto& root : roots) {
        const auto folder = KnownFolder(*root.id);
        if (folder.size() < 3 || folder[1] != L':') continue;
        const auto path = folder + L"\\" + relative;
        check(path, root.key, relative);
        if (root.mirror) {
            auto moved = path;
            moved[0] = (moved[0] == L'C' || moved[0] == L'c') ? L'D' : L'C';
            check(moved, root.key, relative);
        }
    }
    const auto local = KnownFolder(FOLDERID_LocalAppData);
    auto alternate = local;
    for (wchar_t& c : alternate) {
        if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        else if (c == L'\\') c = L'/';
    }
    check(alternate + L"/Template path test/cache/../sample.exe", L"localappdata", relative);
    check(L"\\\\?\\" + local + L"\\" + relative, L"localappdata", relative);
    const auto outside = windows + L"-Other\\" + relative;
    check(outside, L"driveroot", outside.substr(3));
    const std::wstring otherDrive = systemDrive == L"Z:" ? L"Y:" : L"Z:";
    check(otherDrive + L"\\Portable\\sample.exe", L"driveroot", L"Portable\\sample.exe");
    RequireTemplate(from(L"\\\\server\\share\\sample.exe").discovery.empty(),
        "network application invented a local discovery path");
    Directory dir;
    const auto longFolder = dir.File(L"Long template discovery folder");
    RequireTemplate(CreateDirectoryW(longFolder.c_str(), nullptr) != FALSE, "cannot create long discovery path");
    const auto longPath = longFolder + L"\\long executable name.exe";
    Write(longPath, "fixture");
    const DWORD length = GetShortPathNameW(longPath.c_str(), nullptr, 0);
    RequireTemplate(length != 0, "cannot resolve short discovery path");
    std::wstring shortPath(length, L'\0');
    const DWORD written = GetShortPathNameW(longPath.c_str(), shortPath.data(), length);
    RequireTemplate(written && written < length, "cannot read short discovery path");
    shortPath.resize(written);
    const auto expected = from(longPath), shortened = from(shortPath);
    RequireTemplate(shortened.discovery == expected.discovery &&
        shortened.settings.at(L"executables") == expected.settings.at(L"executables"),
        "short application path was not expanded before inferring discovery");
    RequireTemplate(DeleteFileW(longPath.c_str()) && RemoveDirectoryW(longFolder.c_str()),
        "cannot remove long discovery path fixture");
}

void FromApplicationRules() {
    Directory dir;
    const auto path = dir.File(L"sample.exe");
    Rule first;
    first.appPath = path; first.appName = L"Sample";
    first.name = L"HTTPS only"; first.autoName = false; first.enabled = false; first.priority = 7;
    first.conds = CondProto | CondDirection | CondRemotePort | CondInterface | CondWfpFlags;
    first.proto = Proto::Tcp; first.dir = Dir::Out; first.action = RuleAction::Drop;
    first.remotePorts = {{443, 443}, {5000, 5010}}; first.localPorts = {{8000, 8001}};
    first.interfaceName = L"Offline Ethernet"; first.conditionFlags = 0x80000011;
    first.services = {{L"Dnscache", L""}, {L"WpnUserService_*", L""}};
    AddrItem addr; RequireTemplate(ParseIpAddr(L"198.51.100.1", addr.addr), "bad test IP");
    first.remoteAddrs.push_back(addr); first.localAddrs.push_back(addr);
    Rule second = first;
    second.autoName = true; second.enabled = true; second.priority = 99;
    second.conds = 0; second.proto = Proto::Udp; second.SyncName();
    std::vector<Rule> rules{first, second};
    RulePresets::TemplateDocument document;
    RequireTemplate(RulePresets::TemplateFromRules(path, L"Example", rules, document) == ERROR_SUCCESS,
        "cannot create template from application rules");
    document.translations[0x0409][L"application"] = L"English example";
    document.translations[0x0419][L"application"] = L"Пример";
    document.translations[0x7777][L"extra_translation"] = L"Preserved custom language";
    document.translations[0x0419][document.rules.front().nameKey] = L"Только HTTPS";
    document.translations[0x7777][document.rules.front().nameKey] = L"Custom-language HTTPS";
    for (unsigned encoding = 0; encoding < 4; ++encoding) {
        auto copy = document; copy.encoding = static_cast<RulePresets::TemplateEncoding>(encoding);
        const auto target = dir.File((L"encoding-" + std::to_wstring(encoding) + L".ini").c_str());
        RequireTemplate(RulePresets::SaveTemplate(target, copy) == ERROR_SUCCESS, "cannot save template encoding");
        RequireTemplate(copy.encoding == static_cast<RulePresets::TemplateEncoding>(encoding), "template encoding changed");
        RequireTemplate(copy.translations == document.translations, "template lost a language or an unused translation");
        for (size_t i = 0; i < rules.size(); ++i) SameRule(rules[i], copy.rules[i].rule);
        const auto generated = RulePresets::Generate(path, {});
        RequireTemplate(generated.size() == rules.size() && generated.front().name == first.name,
            "exported template changed a custom rule name during generation");
        const auto bytes = ReadBytes(target);
        const auto before = PresetCatalogProbe::Inspect();
        auto duplicate = document;
        const DWORD duplicateError = RulePresets::SaveTemplate(target, duplicate);
        RequireTemplate((duplicateError == ERROR_ALREADY_EXISTS || duplicateError == ERROR_FILE_EXISTS) && ReadBytes(target) == bytes &&
            PresetCatalogProbe::Inspect().lifetime.lock() == before.lifetime.lock(), "new template overwrote an existing file or catalog");
        copy.rules[0].rule.name = L"Changed caption";
        const DWORD replaceError = RulePresets::SaveTemplate(target, copy);
        if (replaceError) std::cerr << "replace error=" << replaceError << ", encoding=" << encoding << '\n';
        RequireTemplate(replaceError == ERROR_SUCCESS, "cannot replace editor template");
        RequireTemplate(copy.rules[0].rule.name == L"Changed caption" &&
            copy.translations.at(0x0419).at(copy.rules[0].nameKey) == L"Только HTTPS" &&
            copy.translations.at(0x7777).at(copy.rules[0].nameKey) == L"Custom-language HTTPS",
            "template caption change lost its translations");
        const auto saved = ReadBytes(target);
        RequireTemplate(before.lifetime.expired(), "successful template save retained the old catalog");
        const auto unchanged = PresetCatalogProbe::Inspect();
        Write(dir.File(L"broken.ini"), "[Template]\nHost=invalid\n");
        std::wstring errorFile;
        RequireTemplate(RulePresets::SaveTemplate(target, copy, &errorFile) == ERROR_BAD_FORMAT &&
            errorFile == dir.File(L"broken.ini") && ReadBytes(target) == saved &&
            PresetCatalogProbe::Inspect().lifetime.lock() == unchanged.lifetime.lock(),
            "another invalid INI was ignored or changed the current catalog");
        DeleteFileW(dir.File(L"broken.ini").c_str());
        HANDLE locked = CreateFileW(target.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        RequireTemplate(locked != INVALID_HANDLE_VALUE, "cannot lock template fixture");
        RequireTemplate(RulePresets::SaveTemplate(target, copy) == ERROR_SHARING_VIOLATION &&
            PresetCatalogProbe::Inspect().lifetime.lock() == unchanged.lifetime.lock(), "locked template changed the catalog");
        CloseHandle(locked);
        RequireTemplate(ReadBytes(target) == saved, "locked template changed the file");
        copy.discovery[L"driveroot"] = L"..\\escape.exe";
        RequireTemplate(RulePresets::SaveTemplate(target, copy) == ERROR_BAD_FORMAT && ReadBytes(target) == saved,
            "invalid edited template changed the file");
        copy.discovery.erase(L"driveroot");
        Write(target, saved + (encoding < 2 ? std::string("\n; external edit\n") : std::string(2, '\0')));
        const auto external = ReadBytes(target);
        RequireTemplate(RulePresets::SaveTemplate(target, copy) == ERROR_REVISION_MISMATCH && ReadBytes(target) == external,
            "editor overwrote an external change");
        RequireTemplate(DeleteFileW(target.c_str()), "cannot remove edited encoding fixture");
    }
    auto invalidRules = rules; invalidRules[0].scope = RuleScope::Global;
    RequireTemplate(RulePresets::TemplateFromRules(path, L"Bad", invalidRules, document) == ERROR_INVALID_PARAMETER,
        "global rules were accepted as application rules");
    RequireTemplate(RulePresets::TemplateFromRules(path, L"Bad", {}, document) == ERROR_INVALID_PARAMETER,
        "empty rules were accepted");
}

void ServiceRuleExport() {
    Directory dir;
    const auto path = dir.File(L"service.exe");
    wchar_t self[MAX_PATH]{};
    RequireTemplate(GetModuleFileNameW(nullptr, self, MAX_PATH) && CopyFileW(self, path.c_str(), TRUE),
        "cannot create unsigned service export fixture");
    Rule rule;
    rule.appPath = path; rule.appName = L"Example";
    rule.name = L"HTTPS only"; rule.autoName = false;
    rule.conds = CondProto | CondDirection | CondService;
    rule.services = {{L"ExampleService", L"Example service"}};
    RulePresets::TemplateDocument document;
    RequireTemplate(RulePresets::TemplateFromRules(path, rule.appName, std::span(&rule, 1), document) == ERROR_SUCCESS &&
        document.settings.at(L"host") == L"app_service" && document.settings.at(L"services") == L"ExampleService",
        "exported service rule did not select a service owner");
    document.settings[L"requireservicedll"] = L"1";
    document.settings[L"autowithoutsignature"] = L"1";
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"service.ini"), document) == ERROR_SUCCESS &&
        RulePresets::MayUseService(L"service.exe", L"ExampleService"),
        "exported service template did not request service discovery");
    const ServiceEntry entry{L"ExampleService", L"Example service"};
    RequireTemplate(RulePresets::Generate(path, {{entry}}).empty(),
        "exported service template did not require a verified service DLL");
    const auto generated = RulePresets::Generate(path, {{entry, true}});
    RequireTemplate(generated.size() == 1 && generated.front().name == rule.name &&
        (generated.front().conds & CondService) && generated.front().services.size() == 1 &&
        generated.front().services.front().name == L"ExampleService" && RulePresets::Generate(path, {}).empty(),
        "exported service template lost its name or service restrictions");
    std::atomic_bool cancel{false};
    RequireTemplate(RuleGenerator::VerifyCandidates({path}, {{entry, path, path}}, cancel, {}).rules.empty(),
        "exported service template bypassed unsigned DLL verification");
    RequireTemplate(RuleGenerator::VerifyCandidates({path}, {{entry, path, {}}}, cancel, {}).rules.empty(),
        "exported service template accepted a missing required DLL");
    rule.services.clear();
    RequireTemplate(RulePresets::TemplateFromRules(path, rule.appName, std::span(&rule, 1), document) == ERROR_SUCCESS &&
        document.settings.at(L"host") == L"app_service" && document.settings.at(L"services") == L"*",
        "any-service rule was exported without service discovery");
    rule.conds &= ~CondService;
    rule.services = {{L"ExampleService", L"Example service"}};
    RequireTemplate(RulePresets::TemplateFromRules(path, rule.appName, std::span(&rule, 1), document) == ERROR_SUCCESS &&
        document.settings.at(L"host") == L"app" && !document.settings.contains(L"services"),
        "disabled service condition incorrectly selected a service owner");
    document.settings[L"requireservicedll"] = L"1";
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"invalid-dll.ini"), document) == ERROR_BAD_FORMAT,
        "ordinary application template accepted an ineffective service DLL requirement");
}

void ExecutableNames() {
    Directory dir;
    Rule rule;
    rule.appPath = dir.File(L"sample.exe"); rule.appName = L"Example";
    RulePresets::TemplateDocument document;
    RequireTemplate(RulePresets::TemplateFromRules(rule.appPath, rule.appName, std::span(&rule, 1), document) == ERROR_SUCCESS,
        "cannot create EXE name fixture");
    const auto target = dir.File(L"names.ini");
    for (const wchar_t* invalid : {L"C:\\Apps\\sample.exe", L"Apps/sample.exe", L"C:sample.exe", L"\\\\server\\sample.exe",
            L"\"sample.exe\"", L"*.exe", L"sample?.exe", L"sample.exe;", L";sample.exe", L"sample.exe;;other.exe", L";", L".."}) {
        auto copy = document;
        copy.settings[L"executables"] = invalid;
        const auto before = PresetCatalogProbe::Inspect();
        RequireTemplate(RulePresets::SaveTemplate(target, copy) == ERROR_BAD_FORMAT &&
            GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES &&
            PresetCatalogProbe::Inspect().lifetime.lock() == before.lifetime.lock(),
            "invalid executable filename changed the file or catalog");
    }
    document.settings[L"executables"] = L"sample.exe; helper.exe;Пример.exe";
    RequireTemplate(RulePresets::SaveTemplate(target, document) == ERROR_SUCCESS &&
        RulePresets::Generate(dir.File(L"SAMPLE.EXE"), {}).size() == 1 &&
        RulePresets::Generate(dir.File(L"helper.exe"), {}).size() == 1,
        "valid executable filenames were rejected or did not match");
}

void SignaturePolicy() {
    Directory dir;
    wchar_t self[MAX_PATH]{};
    RequireTemplate(GetModuleFileNameW(nullptr, self, MAX_PATH) != 0, "cannot find unsigned editor test EXE");
    const auto path = dir.File(L"sample.exe");
    RequireTemplate(CopyFileW(self, path.c_str(), TRUE) != FALSE, "cannot copy unsigned test EXE");
    {
        FileSignature::TrustedFile file(path);
        RequireTemplate(file.available() && !file, "signature fixture is not an unsigned readable file");
    }
    Rule rule;
    rule.appPath = path; rule.appName = L"Sample"; rule.autoName = true;
    rule.conds = CondProto | CondDirection | CondRemotePort;
    rule.proto = Proto::Tcp; rule.dir = Dir::Out; rule.remotePorts = {{443, 443}};
    RulePresets::TemplateDocument optional;
    RequireTemplate(RulePresets::TemplateFromRules(path, L"Unsigned", std::span(&rule, 1), optional) == ERROR_SUCCESS,
        "cannot create unsigned template fixture");
    auto strict = optional;
    strict.settings[L"order"] = L"0";
    strict.rules.front().rule.action = RuleAction::Drop;
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"strict.ini"), strict) == ERROR_SUCCESS &&
        RulePresets::RequiresSignature(L"sample.exe") && RulePresets::Generate(path, {}, false).empty(),
        "templates do not require a signature by default");
    optional.settings[L"autowithoutsignature"] = L"1";
    optional.settings[L"order"] = L"1";
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"optional.ini"), optional) == ERROR_SUCCESS,
        "unsigned application template was rejected");
    AskRequest fileless;
    fileless.key.proto = Proto::Tcp; fileless.dir = Dir::Out;
    RequireTemplate(!RulePresets::CanAutoWithoutSignature(fileless),
        "unsigned application template enabled fileless automatic rules");
    std::atomic_bool cancel{false};
    {
        auto result = RuleGenerator::VerifyCandidates({path}, {}, cancel, {});
        RequireTemplate(!result.cancelled && result.rules.size() == 1 && result.rules.front().action == RuleAction::Allow &&
            result.files.size() == 1 && result.files.front().available() && !result.files.front(),
            "unsigned template enabled signature-required rules or lost its file guard");
        HANDLE writer = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        RequireTemplate(writer == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
            "unsigned executable can change before generated rules are applied");
    }
    RequireTemplate(DeleteFileW(dir.File(L"strict.ini").c_str()) && RulePresets::Load(dir.path) == ERROR_SUCCESS &&
        !RulePresets::RequiresSignature(L"sample.exe"), "optional-only template still requires EXE verification");
    {
        const auto result = RuleGenerator::VerifyCandidates({path}, {}, cancel, {});
        RequireTemplate(result.rules.size() == 1 && result.files.size() == 1 && !result.files.front(),
            "optional-only template did not generate rules for unsigned EXE");
    }
    auto service = optional;
    service.sourcePath.clear();
    service.settings[L"host"] = L"app_service";
    service.settings[L"services"] = L"ExampleService";
    service.settings[L"servicetitleformat"] = L"service_title";
    service.translations[0x0409][L"service_title"] = L"%s (%s)";
    service.rules.front().bindServices = true;
    service.rules.front().rule.conds |= CondService;
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"service.ini"), service) == ERROR_SUCCESS,
        "optional-signature service template was rejected");
    {
        const ServiceEntry entry{L"ExampleService", L"Example service"};
        const auto result = RuleGenerator::VerifyCandidates({path}, {{entry, path, path}}, cancel, {});
        RequireTemplate(result.rules.size() == 1 && !(result.rules.front().conds & CondService),
            "EXE signature option also bypassed an unsigned service DLL");
        const auto withoutDll = RuleGenerator::VerifyCandidates({path}, {{entry, path, {}}}, cancel, {});
        RequireTemplate(withoutDll.rules.size() == 2 && std::any_of(withoutDll.rules.begin(), withoutDll.rules.end(),
            [](const Rule& item) { return (item.conds & CondService) && item.services.size() == 1 &&
                item.services.front().name == L"ExampleService"; }), "unsigned service EXE lost service owner restrictions");
    }
    auto invalid = optional;
    invalid.settings[L"autowithoutsignature"] = L"2";
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"invalid.ini"), invalid) == ERROR_BAD_FORMAT,
        "invalid signature flag was accepted");
    RequireTemplate(DeleteFileW(path.c_str()) != FALSE, "cannot remove unsigned test EXE");
    RequireTemplate(RuleGenerator::VerifyCandidates({path}, {}, cancel, {}).rules.empty(),
        "unsigned template accepted a missing executable");
}

void UserTemplateStorage() {
    Directory dir;
    const auto* previous = PresetCatalogProbe::defaultDirectory;
    PresetCatalogProbe::defaultDirectory = &dir.path;
    const auto user = RulePresets::UserTemplateDirectory();
    const auto shippedPath = dir.File(L"same.ini"), userPath = user + L"\\same.ini";
    RequireTemplate(user != RulePresets::TemplateDirectory() &&
        RulePresets::Load() == ERROR_SUCCESS && PresetCatalogProbe::Inspect().presets == 0,
        "missing template folders did not produce an empty catalog");
    Rule rule;
    rule.appPath = dir.File(L"storage.exe"); rule.appName = L"Storage";
    rule.conds = CondProto | CondRemotePort; rule.remotePorts = {{443, 443}};
    RulePresets::TemplateDocument shipped;
    RequireTemplate(RulePresets::TemplateFromRules(rule.appPath, rule.appName, std::span(&rule, 1), shipped) == ERROR_SUCCESS &&
        RulePresets::SaveTemplate(shippedPath, shipped) == ERROR_SUCCESS,
        "cannot save shipped storage fixture");
    const auto originalShipped = ReadBytes(shippedPath);
    RequireTemplate(CreateDirectoryW(user.c_str(), nullptr) != FALSE, "cannot create user template directory");
    auto custom = shipped;
    custom.sourcePath.clear(); custom.originalBytes.clear();
    custom.rules.front().rule.remotePorts = {{8443, 8443}};
    custom.translations[0x0409][L"application"] = L"User storage";
    RequireTemplate(RulePresets::SaveTemplate(userPath, custom) == ERROR_SUCCESS &&
        PresetCatalogProbe::Inspect().presets == 2 && RulePresets::Generate(rule.appPath, {}).size() == 2 &&
        ReadBytes(shippedPath) == originalShipped,
        "saving a user template replaced the shipped template or catalog");
    RequireTemplate(RulePresets::Load() == ERROR_SUCCESS && PresetCatalogProbe::Inspect().presets == 2,
        "default loading did not merge shipped and user templates");
    RequireTemplate(RulePresets::Load(user) == ERROR_SUCCESS && PresetCatalogProbe::Inspect().presets == 1 &&
        RulePresets::Load() == ERROR_SUCCESS, "explicit directory loading lost its isolation");
    shipped.rules.front().rule.remotePorts = {{444, 444}};
    RequireTemplate(RulePresets::SaveTemplate(shippedPath, shipped) == ERROR_SUCCESS &&
        PresetCatalogProbe::Inspect().presets == 2 && RulePresets::Generate(rule.appPath, {}).size() == 2,
        "editing a shipped template dropped user templates");
    const auto userBytes = ReadBytes(userPath), shippedBytes = ReadBytes(shippedPath);
    const auto loaded = PresetCatalogProbe::Inspect();
    const auto bad = dir.File(L"broken.ini");
    Write(bad, "[Template]\nHost=invalid\n");
    std::wstring errorFile;
    RequireTemplate(RulePresets::Load({}, &errorFile) == ERROR_BAD_FORMAT && errorFile == bad &&
        RulePresets::SaveTemplate(userPath, custom, &errorFile) == ERROR_BAD_FORMAT && errorFile == bad &&
        RulePresets::DeleteTemplate(userPath, &errorFile) == ERROR_BAD_FORMAT && errorFile == bad &&
        ReadBytes(userPath) == userBytes && ReadBytes(shippedPath) == shippedBytes &&
        PresetCatalogProbe::Inspect().lifetime.lock() == loaded.lifetime.lock(),
        "an invalid shipped template was ignored or a failed operation changed files or catalog");
    RequireTemplate(RulePresets::DeleteTemplate(bad, &errorFile) == ERROR_SUCCESS && errorFile.empty() &&
        GetFileAttributesW(bad.c_str()) == INVALID_FILE_ATTRIBUTES && PresetCatalogProbe::Inspect().presets == 2,
        "a broken template could not be deleted without parsing it");
    Write(user + L"\\broken.ini", "[Template]\nHost=invalid\n");
    const auto beforeFailure = PresetCatalogProbe::Inspect();
    RequireTemplate(RulePresets::SaveTemplate(shippedPath, shipped, &errorFile) == ERROR_BAD_FORMAT &&
        errorFile == user + L"\\broken.ini" &&
        RulePresets::Load({}, &errorFile) == ERROR_BAD_FORMAT && errorFile == user + L"\\broken.ini" &&
        PresetCatalogProbe::Inspect().lifetime.lock() == beforeFailure.lifetime.lock(),
        "an invalid user template was ignored by the combined catalog");
    RequireTemplate(RulePresets::DeleteTemplate(user + L"\\broken.ini") == ERROR_SUCCESS,
        "cannot remove broken user template");
    const auto beforeDelete = PresetCatalogProbe::Inspect();
    HANDLE locked = CreateFileW(userPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    RequireTemplate(locked != INVALID_HANDLE_VALUE, "cannot lock user template");
    RequireTemplate(RulePresets::DeleteTemplate(userPath, &errorFile) == ERROR_SHARING_VIOLATION &&
        errorFile == userPath && ReadBytes(userPath) == userBytes &&
        PresetCatalogProbe::Inspect().lifetime.lock() == beforeDelete.lifetime.lock(),
        "failed deletion changed the user template or active catalog");
    CloseHandle(locked);
    RequireTemplate(RulePresets::DeleteTemplate(userPath, &errorFile) == ERROR_SUCCESS && errorFile.empty() &&
        beforeDelete.lifetime.expired() && PresetCatalogProbe::Inspect().presets == 1 &&
        ReadBytes(shippedPath) == shippedBytes && RulePresets::Generate(rule.appPath, {}).size() == 1,
        "deleting a user template also removed its shipped namesake or kept stale rules");
    const auto beforeMissing = PresetCatalogProbe::Inspect();
    RequireTemplate(RulePresets::DeleteTemplate(userPath) == ERROR_FILE_NOT_FOUND &&
        RulePresets::DeleteTemplate(dir.File(L"notes.txt")) == ERROR_INVALID_NAME &&
        PresetCatalogProbe::Inspect().lifetime.lock() == beforeMissing.lifetime.lock(),
        "invalid deletion changed the active catalog");
    RequireTemplate(RulePresets::DeleteTemplate(shippedPath) == ERROR_SUCCESS &&
        PresetCatalogProbe::Inspect().presets == 0 && RulePresets::Generate(rule.appPath, {}).empty(),
        "deleting the final shipped template retained its rules");
    RequireTemplate(RemoveDirectoryW(user.c_str()) && RulePresets::Load() == ERROR_SUCCESS &&
        PresetCatalogProbe::Inspect().presets == 0, "missing user directory prevented loading");
    PresetCatalogProbe::defaultDirectory = previous;
}

struct WindowScript {
    static inline WindowScript* active = nullptr;
    static constexpr UINT message = WM_APP + 720;
    HHOOK hook = nullptr;
    std::function<void(HWND)> action, messageBox;
    bool messageBoxOnActivate = false;
    unsigned calls = 0;
    explicit WindowScript(std::function<void(HWND)> callback, std::function<void(HWND)> onMessage = {})
        : action(std::move(callback)), messageBox(std::move(onMessage)) {
        active = this;
        hook = SetWindowsHookExW(WH_CBT, Activate, nullptr, GetCurrentThreadId());
        RequireTemplate(hook != nullptr, "cannot install template editor UI probe");
    }
    ~WindowScript() { UnhookWindowsHookEx(hook); active = nullptr; }
    static LRESULT CALLBACK Activate(int code, WPARAM wp, LPARAM lp) {
        if (code == HCBT_ACTIVATE && active) {
            HWND window = reinterpret_cast<HWND>(wp);
            wchar_t name[64]{}; GetClassNameW(window, name, static_cast<int>(std::size(name)));
            const bool messageBox = wcscmp(name, L"#32770") == 0;
            RequireTemplate(!messageBox || active->messageBox, "unexpected template editor message box");
            if (messageBox && active->messageBoxOnActivate) {
                ++active->calls;
                active->messageBox(window);
            } else if (messageBox || wcscmp(name, L"FirewallXUiModal") == 0) {
                SetWindowSubclass(window, Process, 720, messageBox);
                PostMessageW(window, message, 0, 0);
            }
        }
        return CallNextHookEx(nullptr, code, wp, lp);
    }
    static LRESULT CALLBACK Process(HWND window, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR messageBox) {
        if (msg == WM_NCDESTROY) RemoveWindowSubclass(window, Process, id);
        if (msg == message && active) {
            // Запоздалое событие владельца не должно управлять открытым вложенным диалогом.
            if (!IsWindowEnabled(window)) return 0;
            ++active->calls;
            if (messageBox) active->messageBox(window);
            else active->action(window);
            return 0;
        }
        return DefSubclassProc(window, msg, wp, lp);
    }
};

void Command(HWND window, int command) { PostMessageW(window, WM_COMMAND, command, 0); }

void Layout(HWND window) {
    RECT client{}; GetClientRect(window, &client);
    for (HWND child = GetWindow(window, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
        if (!IsWindowVisible(child)) continue;
        RECT bounds{}; GetWindowRect(child, &bounds);
        MapWindowPoints(nullptr, window, reinterpret_cast<POINT*>(&bounds), 2);
        RequireTemplate(bounds.left >= 0 && bounds.top >= 0 && bounds.right <= client.right && bounds.bottom <= client.bottom,
            "template editor control is clipped");
    }
}

constexpr const wchar_t* discoveryRoots[] = {L"ProgramFiles", L"CommonProgramFiles", L"LocalAppData",
    L"RoamingAppData", L"ProgramData", L"Windows", L"UserProfile", L"Public", L"Desktop",
    L"Documents", L"Downloads", L"DriveRoot"};

void DiscoveryRoots(HWND window) {
    HWND list = GetDlgItem(window, 620);
    RequireTemplate(ListView_GetItemCount(list) == static_cast<int>(std::size(discoveryRoots)), "discovery roots missing");
    for (size_t i = 0; i < std::size(discoveryRoots); ++i) {
        wchar_t label[64]{};
        ListView_GetItemText(list, static_cast<int>(i), 0, label, static_cast<int>(std::size(label)));
        RequireTemplate(wcscmp(label, discoveryRoots[i]) == 0, "discovery folder name differs from its INI key");
    }
}

void Resources() {
    std::wstring roots;
    for (const auto* root : discoveryRoots) {
        if (!roots.empty()) roots += L'|';
        roots += root;
    }
    size_t count = 0; const auto languages = UiLangs(count);
    for (size_t i = 0; i < count; ++i) {
        SetUiLang(languages[i].lang);
        RequireTemplate(LoadStringResFmt(IDS_TEMPLATE_DELETE_CONFIRM_FMT, L"sample.ini").find(L"sample.ini") != std::wstring::npos,
            "delete confirmation lost its filename placeholder");
        RequireTemplate(LoadStringRes(IDS_TEMPLATE_ROOTS) == roots, "discovery INI keys were translated");
        for (UINT id = IDS_TEMPLATE_MANAGER; id <= IDS_TEMPLATE_UNBIND_SERVICES; ++id) {
            RequireTemplate(FindResourceExW(GetModuleHandleW(nullptr), RT_STRING,
                MAKEINTRESOURCEW((id >> 4) + 1), languages[i].winLangId) != nullptr,
                "missing template editor resource language");
            RequireTemplate(!LoadStringRes(id).empty(), "empty template editor translation");
        }
    }
    SetUiLang(UiLang::English);
}

void Snapshot(HWND window, unsigned step) {
    const DWORD length = GetEnvironmentVariableW(L"FIREWALLX_EDITOR_SCREENSHOTS", nullptr, 0);
    if (!length) return;
    std::wstring folder(length, L'\0');
    folder.resize(GetEnvironmentVariableW(L"FIREWALLX_EDITOR_SCREENSHOTS", folder.data(), length));
    RECT bounds{}; GetWindowRect(window, &bounds);
    const int width = bounds.right - bounds.left, height = bounds.bottom - bounds.top;
    HDC source = GetWindowDC(window), dc = CreateCompatibleDC(source);
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(info.bmiHeader); info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height; info.bmiHeader.biPlanes = 1; info.bmiHeader.biBitCount = 32;
    void* pixels = nullptr;
    HBITMAP bitmap = CreateDIBSection(source, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
    RequireTemplate(bitmap && pixels && source && dc, "cannot capture editor screenshot");
    const auto previous = SelectObject(dc, bitmap);
    RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ALLCHILDREN);
    RequireTemplate(PrintWindow(window, dc, 0) != FALSE, "cannot draw editor screenshot");
    GdiFlush();
    BITMAPFILEHEADER header{};
    header.bfType = 0x4d42; header.bfOffBits = sizeof(header) + sizeof(info.bmiHeader);
    const DWORD size = static_cast<DWORD>(width * height * 4);
    header.bfSize = header.bfOffBits + size;
    std::string bytes(reinterpret_cast<const char*>(&header), sizeof(header));
    bytes.append(reinterpret_cast<const char*>(&info.bmiHeader), sizeof(info.bmiHeader));
    bytes.append(static_cast<const char*>(pixels), size);
    Write(folder + L"\\editor-" + std::to_wstring(step) + L".bmp", bytes);
    SelectObject(dc, previous); DeleteObject(bitmap); DeleteDC(dc); ReleaseDC(window, source);
}

void Windows() {
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_LISTVIEW_CLASSES | ICC_LINK_CLASS | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    Directory dir;
    const auto* previous = PresetCatalogProbe::defaultDirectory;
    PresetCatalogProbe::defaultDirectory = &dir.path;
    Rule rule;
    rule.appPath = dir.File(L"example.exe"); rule.appName = L"Example";
    rule.name = L"HTTPS"; rule.autoName = false; rule.conds = CondProto | CondDirection | CondRemotePort;
    rule.remotePorts = {{443, 443}};
    const std::vector<Rule> rules{rule};
    unsigned step = 0;
    {
        WindowScript script([&](HWND window) {
            Layout(window);
            if (step == 0 || step == 1 || step == 2 || step == 5 || step == 6 || step == 9 || step == 11)
                Snapshot(window, step);
            switch (step++) {
            case 0:
                RequireTemplate(GetDlgItem(window, 680) && GetDlgItem(window, 684), "template document editor is missing");
                SetDlgItemTextW(window, 680, L"Edited example"); SetDlgItemTextW(window, 682, L"created.ini");
                Command(window, 684); break;
            case 1:
                RequireTemplate(ListView_GetItemCount(GetDlgItem(window, 400)) == 1, "template rule list missing");
                Command(window, 402); break;
            case 2:
                RequireTemplate(GetDlgItem(window, 300) != nullptr, "template did not reuse the rule editor");
                SetDlgItemTextW(window, 305, L"Custom caption"); Command(window, IDOK); break;
            case 3: Command(window, IDOK); break;
            case 4: Command(window, 685); break;
            case 5:
                DiscoveryRoots(window);
                SendDlgItemMessageW(window, 622, BM_SETCHECK, BST_UNCHECKED, 0);
                SendDlgItemMessageW(window, 623, BM_SETCHECK, BST_CHECKED, 0);
                SetDlgItemTextW(window, 624, L"D:");
                ListView_SetItemState(GetDlgItem(window, 620), 0, LVIS_SELECTED, LVIS_SELECTED);
                Command(window, 621); break;
            case 6:
                SetDlgItemTextW(window, 600, L"Vendor\\example.exe\r\nVendor\\*\\helper.exe");
                Command(window, IDOK); break;
            case 7: Command(window, IDOK); break;
            case 8: Command(window, 686); break;
            case 9:
                RequireTemplate(SendDlgItemMessageW(window, 660, CB_GETCOUNT, 0, 0) >= 34, "translation languages missing");
                Command(window, IDOK); break;
            case 10: Command(window, 687); break;
            case 11:
                RequireTemplate(SendDlgItemMessageW(window, 640, CB_GETCOUNT, 0, 0) == 7, "template owner types missing");
                RequireTemplate(IsWindowEnabled(GetDlgItem(window, 649)) &&
                    SendDlgItemMessageW(window, 649, BM_GETCHECK, 0, 0) == BST_UNCHECKED,
                    "EXE signature option is unavailable or disabled by default");
                SendDlgItemMessageW(window, 649, BM_SETCHECK, BST_CHECKED, 0);
                Command(window, IDOK); break;
            case 12: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected editor activation");
            }
        });
        RequireTemplate(TemplateEditor::CreateFromRules(nullptr, GetModuleHandleW(nullptr), rule.appPath, rule.appName, rules),
            "template UI did not save");
        RequireTemplate(step == 13, "template UI script was incomplete");
    }
    RulePresets::TemplateDocument saved;
    RequireTemplate(RulePresets::ReadTemplate(RulePresets::UserTemplateDirectory() + L"\\created.ini", saved) == ERROR_SUCCESS &&
        saved.rules.size() == 1 && saved.rules.front().rule.name == L"Custom caption" &&
        saved.settings.at(L"autowithoutsignature") == L"1" &&
        saved.discovery.at(L"drives") == L"fixed;D:" && saved.discovery.at(L"programfiles") == L"Vendor\\example.exe;Vendor\\*\\helper.exe",
        "template UI did not preserve edited rules or search settings");
    RequireTemplate(rule.name == L"HTTPS" && rule.appPath == rules.front().appPath, "template UI mutated application rules");
    for (UiLang language : {UiLang::Russian, UiLang::Arabic, UiLang::Chinese}) {
        SetUiLang(language);
        bool requested = false, opened = false;
        WindowScript script([&](HWND window) {
            Layout(window);
            if (GetDlgItem(window, 620)) {
                DiscoveryRoots(window);
                Snapshot(window, 40 + static_cast<unsigned>(language));
                opened = true;
                Command(window, IDCANCEL);
            } else if (!requested) {
                requested = true;
                Command(window, 685);
            } else Command(window, IDCANCEL);
        });
        RequireTemplate(!TemplateEditor::CreateFromRules(nullptr, GetModuleHandleW(nullptr), rule.appPath, rule.appName, rules),
            "cancelled template UI saved a template");
        RequireTemplate(opened, "localized discovery editor was not checked");
    }
    for (UiLang language : {UiLang::Russian, UiLang::English}) {
        SetUiLang(language);
        Rule linkRule = rule;
        linkRule.appPath = KnownFolder(FOLDERID_ProgramFilesCommon) + L"\\Template path test\\example.exe";
        const bool onSystemDrive = EqualNoCase(linkRule.appPath.substr(0, 2), KnownFolder(FOLDERID_Windows).substr(0, 2));
        RuleStore store;
        store.Add(linkRule);
        bool opened = false, discoveryChecked = false;
        WindowScript script([&](HWND window) {
            Layout(window);
            if (GetDlgItem(window, 620)) {
                wchar_t common[MAX_PATH]{}, program[MAX_PATH]{}, drive[8]{};
                ListView_GetItemText(GetDlgItem(window, 620), 1, 1, common, MAX_PATH);
                ListView_GetItemText(GetDlgItem(window, 620), 0, 1, program, MAX_PATH);
                GetDlgItemTextW(window, 624, drive, static_cast<int>(std::size(drive)));
                RequireTemplate(wcscmp(common, L"Template path test\\example.exe") == 0 && !*program &&
                    drive == (onSystemDrive ? std::wstring() : FoldCaseCopy(linkRule.appPath.substr(0, 2))) &&
                    SendDlgItemMessageW(window, 622, BM_GETCHECK, 0, 0) == (onSystemDrive ? BST_CHECKED : BST_UNCHECKED) &&
                    SendDlgItemMessageW(window, 623, BM_GETCHECK, 0, 0) == BST_UNCHECKED,
                    "create-template link did not prefill the exact discovery folder, path and drive");
                discoveryChecked = true;
                Command(window, IDCANCEL);
                return;
            }
            if (GetDlgItem(window, 680)) {
                if (!opened) { opened = true; Command(window, 685); }
                else Command(window, IDCANCEL);
                return;
            }
            if (opened) {
                Command(window, IDCANCEL);
                return;
            }
            const std::wstring caption = LoadStringRes(IDS_TEMPLATE_FROM_RULES);
            RequireTemplate(!FindWindowExW(window, nullptr, L"Button", caption.c_str()),
                "create-template button was not removed");
            HWND link = GetDlgItem(window, 422);
            wchar_t className[32]{};
            GetClassNameW(link, className, static_cast<int>(std::size(className)));
            RequireTemplate(link && wcscmp(className, WC_LINK) == 0 && IsWindowVisible(link) &&
                (GetWindowLongPtrW(link, GWL_STYLE) & WS_TABSTOP),
                "create-template link is missing or cannot receive keyboard focus");
            LITEM item{};
            item.mask = LIF_ITEMINDEX | LIF_STATE;
            item.stateMask = LIS_ENABLED;
            RequireTemplate(SendMessageW(link, LM_GETITEM, 0, reinterpret_cast<LPARAM>(&item)) &&
                (item.state & LIS_ENABLED), "create-template control does not contain an enabled link");
            RECT bounds{}, ok{}, cancel{}, client{};
            GetWindowRect(link, &bounds);
            GetWindowRect(GetDlgItem(window, IDOK), &ok);
            GetWindowRect(GetDlgItem(window, IDCANCEL), &cancel);
            GetClientRect(window, &client);
            MapWindowPoints(window, nullptr, reinterpret_cast<POINT*>(&client), 2);
            RequireTemplate(bounds.left - client.left == client.right - cancel.right && bounds.right < ok.left &&
                bounds.bottom == ok.bottom && bounds.bottom == cancel.bottom,
                "create-template link does not align with the footer margins");
            SIZE ideal{};
            SendMessageW(link, LM_GETIDEALSIZE, bounds.right - bounds.left, reinterpret_cast<LPARAM>(&ideal));
            RequireTemplate(ideal.cy > 0 && ideal.cy <= bounds.bottom - bounds.top,
                "create-template link caption is clipped");
            Snapshot(window, 20 + static_cast<unsigned>(CurrentUiLang()));
            NMLINK notification{};
            notification.hdr = {link, static_cast<UINT_PTR>(GetDlgCtrlID(link)),
                language == UiLang::Russian ? NM_CLICK : NM_RETURN};
            SendMessageW(window, WM_NOTIFY, notification.hdr.idFrom, reinterpret_cast<LPARAM>(&notification));
            RequireTemplate(opened && discoveryChecked, "create-template link did not open the template and discovery editors");
            Command(window, IDCANCEL);
        });
        RequireTemplate(!AppRulesEditor::Run(nullptr, GetModuleHandleW(nullptr), store, linkRule.appPath, linkRule.appName),
            "cancelled application editor saved changes");
        RequireTemplate(script.calls >= 2, "application rule editor link probe was incomplete");
    }
    SetUiLang(UiLang::English);
    {
        WindowScript script([](HWND window) {
            Layout(window);
            RequireTemplate(ListView_GetItemCount(GetDlgItem(window, 701)) == 1, "template manager list missing");
            Command(window, IDOK);
        });
        TemplateEditor::Run(nullptr, GetModuleHandleW(nullptr));
    }
    PresetCatalogProbe::defaultDirectory = previous;
}

void ManagerStorage() {
    Directory dir;
    const auto* previous = PresetCatalogProbe::defaultDirectory;
    PresetCatalogProbe::defaultDirectory = &dir.path;
    const auto instance = GetModuleHandleW(nullptr);
    const auto shippedPath = dir.File(L"same.ini");
    const auto userPath = RulePresets::UserTemplateDirectory() + L"\\same.ini";
    Rule rule;
    rule.appPath = dir.File(L"storage.exe"); rule.appName = L"Storage";
    RulePresets::TemplateDocument document;
    RequireTemplate(RulePresets::TemplateFromRules(rule.appPath, rule.appName, std::span(&rule, 1), document) == ERROR_SUCCESS &&
        RulePresets::SaveTemplate(shippedPath, document) == ERROR_SUCCESS, "cannot create manager storage fixture");
    const auto shippedBytes = ReadBytes(shippedPath);
    unsigned step = 0;
    {
        WindowScript script([&](HWND window) {
            Layout(window);
            switch (step++) {
            case 0:
                RequireTemplate(ListView_GetItemCount(GetDlgItem(window, 701)) == 1 &&
                    !IsWindowEnabled(GetDlgItem(window, 706)), "manager delete button must require a selection");
                ListView_SetItemState(GetDlgItem(window, 701), 0, LVIS_SELECTED, LVIS_SELECTED);
                Command(window, 704); break;
            case 1:
                SetDlgItemTextW(window, 680, L"User copy"); SetDlgItemTextW(window, 682, L"same.ini");
                Command(window, IDOK); break;
            case 2:
                RequireTemplate(ListView_GetItemCount(GetDlgItem(window, 701)) == 2,
                    "manager did not show both templates with the same filename");
                Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected manager copy activation");
            }
        });
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(step == 3 && ReadBytes(shippedPath) == shippedBytes &&
            RulePresets::ReadTemplate(userPath, document) == ERROR_SUCCESS &&
            RulePresets::TemplateText(document, L"application") == L"User copy",
            "copy did not create a separate user template");
    }
    for (const bool user : {false, true}) {
        const auto otherBytes = ReadBytes(user ? shippedPath : userPath);
        step = 0;
        WindowScript script([&](HWND window) {
            switch (step++) {
            case 0: {
                HWND list = GetDlgItem(window, 701);
                if (user) SetDlgItemTextW(window, 700, L"user_templates\\same.ini");
                wchar_t file[80]{}, path[MAX_PATH]{};
                ListView_GetItemText(list, 0, 1, file, static_cast<int>(std::size(file)));
                RequireTemplate(file == std::wstring(user ? L"user_templates\\same.ini" : L"templates\\same.ini"),
                    "manager did not distinguish source folders");
                ListView_SetItemState(list, 0, LVIS_SELECTED, LVIS_SELECTED);
                GetDlgItemTextW(window, 705, path, MAX_PATH);
                RequireTemplate(path == (user ? userPath : shippedPath) && IsWindowEnabled(GetDlgItem(window, 706)),
                    "manager selected the wrong template path");
                Command(window, 703); break;
            }
            case 1:
                RequireTemplate((GetWindowLongPtrW(GetDlgItem(window, 682), GWL_STYLE) & ES_READONLY) != 0,
                    "existing template filename is editable");
                SetDlgItemTextW(window, 680, user ? L"Edited user" : L"Edited shipped");
                Command(window, IDOK); break;
            case 2: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected manager edit activation");
            }
        });
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(step == 3 && ReadBytes(user ? shippedPath : userPath) == otherBytes &&
            RulePresets::ReadTemplate(user ? userPath : shippedPath, document) == ERROR_SUCCESS &&
            RulePresets::TemplateText(document, L"application") == (user ? L"Edited user" : L"Edited shipped"),
            "editing a template moved it or changed the other folder's file");
    }
    step = 0;
    {
        WindowScript script([&](HWND window) {
            switch (step++) {
            case 0: Command(window, 702); break;
            case 1:
                SetDlgItemTextW(window, 680, L"New user template"); SetDlgItemTextW(window, 681, L"storage.exe");
                SetDlgItemTextW(window, 682, L"new.ini"); Command(window, IDOK); break;
            case 2: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected new template activation");
            }
        });
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(step == 3 &&
            RulePresets::ReadTemplate(RulePresets::UserTemplateDirectory() + L"\\new.ini", document) == ERROR_SUCCESS &&
            GetFileAttributesW(dir.File(L"new.ini").c_str()) == INVALID_FILE_ATTRIBUTES,
            "new template was not saved to user_templates");
    }
    for (unsigned operation = 0; operation < 3; ++operation) {
        const bool user = operation < 2, confirm = operation != 0;
        const auto path = user ? userPath : shippedPath;
        const auto original = ReadBytes(path);
        const auto before = PresetCatalogProbe::Inspect();
        step = 0;
        unsigned confirmations = 0;
        WindowScript script([&](HWND window) {
            Layout(window);
            if (step++ != 0) { Command(window, IDOK); return; }
            HWND list = GetDlgItem(window, 701);
            const wchar_t* expected = user ? L"user_templates\\same.ini" : L"templates\\same.ini";
            int selected = -1;
            for (int row = 0; row < ListView_GetItemCount(list); ++row) {
                wchar_t file[80]{};
                ListView_GetItemText(list, row, 1, file, static_cast<int>(std::size(file)));
                if (wcscmp(file, expected) == 0) selected = row;
            }
            RequireTemplate(selected >= 0, "cannot select template for deletion");
            ListView_SetItemState(list, selected, LVIS_SELECTED, LVIS_SELECTED);
            if (operation == 2) {
                NMLVKEYDOWN key{}; key.hdr = {list, 701, LVN_KEYDOWN}; key.wVKey = VK_DELETE;
                SendMessageW(window, WM_NOTIFY, 701, reinterpret_cast<LPARAM>(&key));
                Command(window, IDOK);
            } else Command(window, 706);
        }, [&](HWND message) {
            ++confirmations;
            RequireTemplate(GetDlgItem(message, IDYES) && GetDlgItem(message, IDNO), "deletion has no confirmation");
            const auto text = LoadStringResFmt(IDS_TEMPLATE_DELETE_CONFIRM_FMT, path.c_str());
            RequireTemplate(FindWindowExW(message, nullptr, L"Static", text.c_str()) != nullptr &&
                GetDlgCtrlID(GetFocus()) == IDNO, "deletion confirmation has wrong path or unsafe default");
            Command(message, confirm ? IDYES : IDNO);
        });
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(confirmations == 1, "deletion did not request exactly one confirmation");
        if (confirm) {
            RequireTemplate(GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES && before.lifetime.expired() &&
                PresetCatalogProbe::Inspect().presets == before.presets - 1,
                "confirmed deletion did not remove the selected file and catalog entry");
        } else {
            RequireTemplate(ReadBytes(path) == original && PresetCatalogProbe::Inspect().lifetime.lock() == before.lifetime.lock(),
                "cancelled deletion changed a file or active catalog");
        }
    }
    RequireTemplate(GetFileAttributesW((RulePresets::UserTemplateDirectory() + L"\\new.ini").c_str()) != INVALID_FILE_ATTRIBUTES,
        "deleting a different template removed the new user template");
    PresetCatalogProbe::defaultDirectory = previous;
}

void EditorRegressions() {
    Directory dir;
    const auto* previous = PresetCatalogProbe::defaultDirectory;
    PresetCatalogProbe::defaultDirectory = &dir.path;
    const auto instance = GetModuleHandleW(nullptr);
    Rule rule;
    rule.appPath = dir.File(L"example.exe"); rule.appName = L"Example";
    RulePresets::TemplateDocument document;
    RequireTemplate(RulePresets::TemplateFromRules(rule.appPath, rule.appName, std::span(&rule, 1), document) == ERROR_SUCCESS,
        "cannot create editor regression fixture");
    document.settings[L"host"] = L"app_service";
    document.settings[L"services"] = L"ExampleService";
    document.settings[L"servicetitleformat"] = L"service_title";
    document.translations[0x0409][L"service_title"] = L"%s (%s)";
    document.rules.front().bindServices = true;
    document.rules.front().rule.conds |= CondService;
    unsigned step = 0;
    {
        WindowScript script([&](HWND window) {
            switch (step++) {
            case 0: Command(window, 401); break;
            case 1: {
                HWND conditions = GetDlgItem(window, 300);
                RequireTemplate(conditions && SendDlgItemMessageW(window, 312, BM_GETCHECK, 0, 0) == BST_CHECKED &&
                    ListView_GetCheckState(conditions, 2), "new service template rule did not enable its service condition");
                SendDlgItemMessageW(window, 312, BM_CLICK, 0, 0);
                ListView_SetCheckState(conditions, 2, FALSE);
                SendDlgItemMessageW(window, 312, BM_CLICK, 0, 0);
                RequireTemplate(ListView_GetCheckState(conditions, 2), "enabling template service binding left its condition disabled");
                Command(window, IDOK); break;
            }
            case 2: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected service rule activation");
            }
        });
        RequireTemplate(AppRulesEditor::EditTemplate(nullptr, instance, document) && step == 3,
            "new service rule UI script was incomplete");
    }
    RequireTemplate(document.rules.size() == 2 && document.rules.back().bindServices &&
        (document.rules.back().rule.conds & CondService), "new service rule lost its owner binding on acceptance");
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"service.ini"), document) == ERROR_SUCCESS,
        "cannot save service editor fixture");
    auto unboundOwner = document;
    unboundOwner.sourcePath.clear();
    unboundOwner.settings[L"host"] = L"app";
    unboundOwner.settings.erase(L"services");
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"unbound.ini"), unboundOwner) == ERROR_BAD_FORMAT &&
        GetFileAttributesW(dir.File(L"unbound.ini").c_str()) == INVALID_FILE_ATTRIBUTES,
        "bound service rule was silently saved with an unrestricted application owner");
    step = 0;
    unsigned bindingWarnings = 0;
    {
        WindowScript script([&](HWND window) {
            switch (step++) {
            case 0:
                ListView_SetItemState(GetDlgItem(window, 701), 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                Command(window, 704); break;
            case 1: SetDlgItemTextW(window, 682, L"switched.ini"); Command(window, 687); break;
            case 2: SendDlgItemMessageW(window, 640, CB_SETCURSEL, 0, 0); Command(window, IDOK); break;
            case 3:
            case 4:
            case 5:
                RequireTemplate(GetDlgItem(window, 640) != nullptr, "invalid owner type closed the advanced editor");
                SendDlgItemMessageW(window, 640, CB_SETCURSEL, step, 0); Command(window, IDOK); break;
            case 6:
                RequireTemplate(GetDlgItem(window, 640) != nullptr, "service binding validation did not keep the editor open");
                SendDlgItemMessageW(window, 640, CB_SETCURSEL, 2, 0); Command(window, IDOK); break;
            case 7: Command(window, 684); break;
            case 8: Command(window, IDOK); break;
            case 9: Command(window, IDOK); break;
            case 10: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected owner-switch activation");
            }
        }, [&](HWND message) {
            ++bindingWarnings;
            const auto text = LoadStringRes(IDS_TEMPLATE_UNBIND_SERVICES);
            RequireTemplate(FindWindowExW(message, nullptr, L"Static", text.c_str()) != nullptr,
                "invalid owner type did not explain how to resolve service bindings");
            PostMessageW(message, WM_CLOSE, 0, 0);
            // Не полагаемся на повторную активацию владельца после закрытия сообщения.
            PostMessageW(GetWindow(message, GW_OWNER), WindowScript::message, 0, 0);
        });
        script.messageBoxOnActivate = true;
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(step == 11 && bindingWarnings == 4, "owner-switch validation UI script was incomplete");
    }
    RulePresets::TemplateDocument switched;
    RequireTemplate(RulePresets::ReadTemplate(RulePresets::UserTemplateDirectory() + L"\\switched.ini", switched) == ERROR_SUCCESS &&
        std::all_of(switched.rules.begin(), switched.rules.end(), [](const auto& item) {
            return item.bindServices && (item.rule.conds & CondService);
        }), "switching owner type lost a template service binding");
    RequireTemplate(RulePresets::Generate(rule.appPath, {{L"OtherService", L""}}).empty(),
        "owner switching broadened a service template to other services");
    step = 0;
    bindingWarnings = 0;
    {
        WindowScript script([&](HWND window) {
            switch (step++) {
            case 0:
                SetDlgItemTextW(window, 700, L"templates\\service.ini");
                ListView_SetItemState(GetDlgItem(window, 701), 0, LVIS_SELECTED, LVIS_SELECTED);
                Command(window, 703); break;
            case 1: Command(window, 687); break;
            case 2:
                SendDlgItemMessageW(window, 640, CB_SETCURSEL, 0, 0);
                SetDlgItemTextW(window, 642, L""); Command(window, IDOK); break;
            case 3:
                RequireTemplate(GetDlgItem(window, 640) != nullptr, "rejected owner change left the advanced editor");
                Command(window, IDCANCEL); break;
            case 4: Command(window, 687); break;
            case 5: {
                wchar_t services[64]{};
                GetDlgItemTextW(window, 642, services, static_cast<int>(std::size(services)));
                RequireTemplate(SendDlgItemMessageW(window, 640, CB_GETCURSEL, 0, 0) == 2 &&
                    wcscmp(services, L"ExampleService") == 0, "cancelled owner change modified template settings");
                Command(window, IDOK); break;
            }
            case 6: Command(window, IDOK); break;
            case 7: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected cancelled owner-change activation");
            }
        }, [&](HWND message) {
            ++bindingWarnings;
            PostMessageW(message, WM_CLOSE, 0, 0);
            // Не полагаемся на повторную активацию владельца после закрытия сообщения.
            PostMessageW(GetWindow(message, GW_OWNER), WindowScript::message, 0, 0);
        });
        script.messageBoxOnActivate = true;
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(step == 8 && bindingWarnings == 1, "cancelled owner-change UI script was incomplete");
    }
    step = 0;
    {
        WindowScript script([&](HWND window) {
            switch (step++) {
            case 0:
                SetDlgItemTextW(window, 700, L"templates\\service.ini");
                ListView_SetItemState(GetDlgItem(window, 701), 0, LVIS_SELECTED, LVIS_SELECTED);
                Command(window, 703); break;
            case 1: Command(window, 684); break;
            case 2:
            case 4:
                ListView_SetItemState(GetDlgItem(window, 400), step == 3 ? 0 : 1, LVIS_SELECTED, LVIS_SELECTED);
                Command(window, 402); break;
            case 3:
            case 5:
                RequireTemplate(SendDlgItemMessageW(window, 312, BM_GETCHECK, 0, 0) == BST_CHECKED,
                    "service binding disappeared before explicit editing");
                SendDlgItemMessageW(window, 312, BM_CLICK, 0, 0);
                ListView_SetCheckState(GetDlgItem(window, 300), 2, FALSE);
                Command(window, IDOK); break;
            case 6: Command(window, IDOK); break;
            case 7: Command(window, 687); break;
            case 8:
                SendDlgItemMessageW(window, 640, CB_SETCURSEL, 0, 0);
                SetDlgItemTextW(window, 642, L"");
                SendDlgItemMessageW(window, 648, BM_SETCHECK, BST_UNCHECKED, 0);
                Command(window, IDOK); break;
            case 9: Command(window, IDOK); break;
            case 10: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected explicit owner-change activation");
            }
        });
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(step == 11, "explicit owner-change UI script was incomplete");
    }
    RulePresets::TemplateDocument application;
    RequireTemplate(RulePresets::ReadTemplate(dir.File(L"service.ini"), application) == ERROR_SUCCESS &&
        application.settings.at(L"host") == L"app" && !application.settings.contains(L"services") &&
        std::all_of(application.rules.begin(), application.rules.end(), [](const auto& item) {
            return !item.bindServices && !(item.rule.conds & CondService) && item.rule.scope == RuleScope::App;
        }), "explicit owner change did not preserve the user's service condition choices");
    RequireTemplate(DeleteFileW(dir.File(L"service.ini").c_str()) && DeleteFileW((RulePresets::UserTemplateDirectory() + L"\\switched.ini").c_str()),
        "cannot remove service editor fixtures");

    auto& item = document.rules.front();
    document.rules.resize(1);
    document.settings = {{L"id", L"editor_nameformat"}, {L"host", L"app"}, {L"executables", L"example.exe"}, {L"generate", L"1"}};
    document.sourcePath.clear();
    document.translations.clear();
    document.translations[0x0409] = {{L"editor_nameformat", L"Title EN"}, {L"editor_nameformat_", L"Reserved EN"},
        {L"editor_servicetitleformat", L"Reserved title format"}, {L"editor_servicetitleformat_", L"Reserved EN format"},
        {L"editor_rule_1", L"HTTPS only"}};
    document.translations[0x0419] = {{L"editor_nameformat", L"Заголовок"}, {L"editor_nameformat__", L"Занято"},
        {L"editor_servicetitleformat__", L"Занятый формат"}, {L"editor_rule_1", L"Только HTTPS"}};
    document.translations[0x7777][L"editor_rule_1"] = L"Custom-language HTTPS";
    item.rule.conds &= ~CondService; item.bindServices = false;
    item.rule.autoName = false; item.rule.name = item.originalName = L"HTTPS only"; item.nameKey = L"editor_rule_1";
    RequireTemplate(RulePresets::SaveTemplate(dir.File(L"copy-source.ini"), document) == ERROR_SUCCESS,
        "cannot save multilingual copy fixture");
    step = 0;
    {
        WindowScript script([&](HWND window) {
            switch (step++) {
            case 0:
                ListView_SetItemState(GetDlgItem(window, 701), 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                Command(window, 703); break;
            case 1: Command(window, 684); break;
            case 2: Command(window, 403); Command(window, 401); break;
            case 3: SetDlgItemTextW(window, 305, L"New manual rule"); Command(window, IDOK); break;
            case 4: Command(window, IDOK); break;
            case 5: Command(window, 686); break;
            case 6: Command(window, IDOK); break;
            case 7: Command(window, 687); break;
            case 8:
                SendDlgItemMessageW(window, 640, CB_SETCURSEL, 2, 0);
                SetDlgItemTextW(window, 642, L"ExampleService"); Command(window, IDOK); break;
            case 9: Command(window, IDOK); break;
            case 10: Command(window, IDOK); break;
            default: RequireTemplate(false, "unexpected copy/format activation");
            }
        });
        TemplateEditor::Run(nullptr, instance);
        RequireTemplate(step == 11, "copy/format UI script was incomplete");
    }
    RulePresets::TemplateDocument copied;
    RequireTemplate(RulePresets::ReadTemplate(dir.File(L"copy-source.ini"), copied) == ERROR_SUCCESS && copied.rules.size() == 3,
        "copied template rule was not saved");
    const auto& first = copied.rules.front();
    const auto& copy = copied.rules[1];
    RequireTemplate(copy.nameKey != first.nameKey && copy.rule.name == first.rule.name + LoadStringRes(IDS_APPED_COPY_SUFFIX) &&
        RulePresets::TemplateText(copied, copy.nameKey, 0x0419) == L"Только HTTPS" &&
        copied.translations.at(0x7777).at(copy.nameKey) == L"Custom-language HTTPS" &&
        RulePresets::TemplateText(copied, first.nameKey, 0x0419) == L"Только HTTPS",
        "duplicated template rule lost translations or changed the original caption");
    RequireTemplate(!copied.settings.contains(L"nameformat") && !copied.settings.contains(L"servicenameformat") &&
        copied.settings.at(L"servicetitleformat") == L"editor_servicetitleformat___" &&
        copied.translations.at(0x0409).at(L"editor_nameformat") == L"Title EN" &&
        copied.translations.at(0x0409).at(L"editor_nameformat_") == L"Reserved EN" &&
        copied.translations.at(0x0419).at(L"editor_nameformat__") == L"Занято" &&
        copied.translations.at(0x0409).at(L"editor_servicetitleformat") == L"Reserved title format" &&
        copied.translations.at(0x0409).at(L"editor_servicetitleformat_") == L"Reserved EN format" &&
        copied.translations.at(0x0419).at(L"editor_servicetitleformat__") == L"Занятый формат",
        "automatic format key overwrote an existing translation");
    const auto generated = RulePresets::Generate(rule.appPath, {{L"ExampleService", L""}});
    RequireTemplate(generated.size() == 3 && generated.front().name == L"HTTPS only" &&
        generated.back().name == L"New manual rule", "adding a manual rule changed other exported rule names");
    PresetCatalogProbe::defaultDirectory = previous;
}

} // анонимное пространство имён

void TestTemplateEditor() {
    const UiLang previous = CurrentUiLang();
    SetUiLang(UiLang::English);
    ShippedRoundTrips();
    ApplicationDiscoveryPaths();
    FromApplicationRules();
    ServiceRuleExport();
    ExecutableNames();
    SignaturePolicy();
    UserTemplateStorage();
    Resources();
    Windows();
    ManagerStorage();
    EditorRegressions();
    SetUiLang(previous);
    RequireTemplate(RulePresets::Load() == ERROR_SUCCESS, "cannot restore shipped catalog after editor tests");
    std::cout << "Template editor tests passed\n";
}
