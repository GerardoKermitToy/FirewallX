#include "FileSignature.h"

#include <bcrypt.h>
#include <wincrypt.h>
#include <mscat.h>
#include <softpub.h>
#include <wintrust.h>

#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace Fixture {

void Check(bool value, const char* message) {
    if (!value) {
        std::cerr << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

struct Catalog {
    bool trusted = false;
    bool infoAvailable = true;
    bool legacyOnly = false;
    bool active = false;
    unsigned checks = 0;
};

struct Model {
    std::vector<Catalog> catalogs;
    bool adminActive = false;
    bool legacy = false;
    unsigned acquisitions = 0;
    unsigned adminReleases = 0;
    unsigned enumerations = 0;
    unsigned catalogInfos = 0;
    unsigned explicitReleases = 0;
    unsigned automaticReleases = 0;
    unsigned trustVerifies = 0;
    unsigned trustCloses = 0;
    unsigned packageLookups = 0;
} model;

void CheckAdmin(HCATADMIN admin) {
    Check(admin == &model && model.adminActive, "invalid catalog administrator");
}

size_t Index(HCATINFO handle) {
    for (size_t i = 0; i < model.catalogs.size(); ++i)
        if (handle == &model.catalogs[i]) return i;
    Check(false, "unknown catalog context");
    return 0;
}

std::wstring CatalogPath(size_t index) {
    return L"catalog-" + std::to_wstring(index) + L".cat";
}

BOOL WINAPI Acquire(HCATADMIN* admin, const GUID*, PCWSTR algorithm,
                    PCCERT_STRONG_SIGN_PARA, DWORD flags) {
    Check(!model.adminActive && flags == 0, "catalog administrator was not released");
    for (const auto& catalog : model.catalogs)
        Check(!catalog.active, "catalog context survived its administrator");
    model.adminActive = true;
    model.legacy = algorithm == nullptr;
    Check(model.legacy || std::wstring(algorithm) == BCRYPT_SHA256_ALGORITHM,
          "unexpected hash algorithm");
    ++model.acquisitions;
    *admin = &model;
    return TRUE;
}

BOOL WINAPI Calculate(HCATADMIN admin, HANDLE file, DWORD* size, BYTE* hash, DWORD flags) {
    CheckAdmin(admin);
    Check(file != INVALID_HANDLE_VALUE && *size >= 1 && flags == 0, "invalid hash request");
    *size = 1;
    hash[0] = 42;
    return TRUE;
}

HCATINFO WINAPI Enumerate(HCATADMIN admin, BYTE* hash, DWORD size, DWORD flags,
                         HCATINFO* previous) {
    CheckAdmin(admin);
    Check(size == 1 && hash[0] == 42 && flags == 0, "invalid catalog enumeration");
    ++model.enumerations;
    size_t index = 0;
    if (previous && *previous) {
        index = Index(*previous);
        auto& catalog = model.catalogs[index];
        Check(catalog.active, "previous catalog was released before enumeration");
        // Следующий вызов перечисления забирает предыдущий контекст, даже в конце списка.
        catalog.active = false;
        ++model.automaticReleases;
        ++index;
    }
    if (index == model.catalogs.size()) return nullptr;
    auto& catalog = model.catalogs[index];
    Check(!catalog.active, "catalog enumeration restarted without releasing its context");
    catalog.active = true;
    return &catalog;
}

BOOL WINAPI CatalogInfo(HCATINFO handle, CATALOG_INFO* info, DWORD flags) {
    const size_t index = Index(handle);
    Check(model.catalogs[index].active && flags == 0 && info->cbStruct == sizeof(*info),
          "invalid catalog information request");
    ++model.catalogInfos;
    if (!model.catalogs[index].infoAvailable) return FALSE;
    wcscpy_s(info->wszCatalogFile, CatalogPath(index).c_str());
    return TRUE;
}

BOOL WINAPI ReleaseCatalog(HCATADMIN admin, HCATINFO handle, DWORD flags) {
    CheckAdmin(admin);
    auto& catalog = model.catalogs[Index(handle)];
    Check(catalog.active && flags == 0, "catalog context was released twice");
    catalog.active = false;
    ++model.explicitReleases;
    return TRUE;
}

BOOL WINAPI ReleaseAdmin(HCATADMIN admin, DWORD flags) {
    CheckAdmin(admin);
    Check(flags == 0, "invalid administrator release flags");
    for (const auto& catalog : model.catalogs)
        Check(!catalog.active, "catalog context leaked");
    model.adminActive = false;
    ++model.adminReleases;
    return TRUE;
}

DWORD WINAPI Attributes(LPCWSTR) {
    ++model.packageLookups;
    return INVALID_FILE_ATTRIBUTES;
}

LONG WINAPI Trust(HWND, GUID*, LPVOID value) {
    auto* data = static_cast<WINTRUST_DATA*>(value);
    if (data->dwStateAction == WTD_STATEACTION_CLOSE) {
        ++model.trustCloses;
        return ERROR_SUCCESS;
    }
    Check(data->dwStateAction == WTD_STATEACTION_VERIFY && data->dwUIChoice == WTD_UI_NONE &&
          data->fdwRevocationChecks == WTD_REVOKE_NONE &&
          data->dwProvFlags == (WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4),
          "signature verification policy changed");
    ++model.trustVerifies;
    if (data->dwUnionChoice == WTD_CHOICE_FILE) return TRUST_E_NOSIGNATURE;
    Check(data->dwUnionChoice == WTD_CHOICE_CATALOG, "unexpected signature verification");
    const auto& info = *data->pCatalog;
    CheckAdmin(info.hCatAdmin);
    Check(info.cbCalculatedFileHash == 1 && info.pbCalculatedFileHash[0] == 42 &&
          std::wstring(info.pcwszMemberTag) == L"2A", "catalog hash was not preserved");
    for (size_t i = 0; i < model.catalogs.size(); ++i) {
        auto& catalog = model.catalogs[i];
        if (CatalogPath(i) != info.pcwszCatalogFilePath) continue;
        Check(catalog.active && catalog.infoAvailable, "catalog context is not usable");
        ++catalog.checks;
        return catalog.trusted && (!catalog.legacyOnly || model.legacy)
            ? ERROR_SUCCESS : TRUST_E_SUBJECT_NOT_TRUSTED;
    }
    Check(false, "unknown catalog was verified");
    return TRUST_E_SUBJECT_NOT_TRUSTED;
}

} // namespace Fixture

// Проверяем настоящий код; криптографические API и поиск MSIX-каталога изолированы от системы.
#define CryptCATAdminAcquireContext2 Fixture::Acquire
#define CryptCATAdminCalcHashFromFileHandle2 Fixture::Calculate
#define CryptCATAdminEnumCatalogFromHash Fixture::Enumerate
#define CryptCATCatalogInfoFromContext Fixture::CatalogInfo
#define CryptCATAdminReleaseCatalogContext Fixture::ReleaseCatalog
#define CryptCATAdminReleaseContext Fixture::ReleaseAdmin
#define GetFileAttributesW Fixture::Attributes
#define WinVerifyTrust Fixture::Trust
#include "../FileSignature.cpp"
#undef WinVerifyTrust
#undef GetFileAttributesW
#undef CryptCATAdminReleaseContext
#undef CryptCATAdminReleaseCatalogContext
#undef CryptCATCatalogInfoFromContext
#undef CryptCATAdminEnumCatalogFromHash
#undef CryptCATAdminCalcHashFromFileHandle2
#undef CryptCATAdminAcquireContext2

namespace {

void Run(const std::wstring& path, const char* name, std::vector<Fixture::Catalog> catalogs,
         bool expected, unsigned algorithms, unsigned enumerations,
         std::initializer_list<unsigned> checks) {
    using Fixture::Check;
    Fixture::model = {};
    Fixture::model.catalogs = std::move(catalogs);
    const bool trusted = static_cast<bool>(FileSignature::TrustedFile(path));
    const auto& model = Fixture::model;
    Check(trusted == expected, name);
    Check(!model.adminActive && model.acquisitions == algorithms &&
          model.adminReleases == algorithms, "unexpected algorithm fallback or administrator leak");
    Check(model.enumerations == enumerations, "catalog enumeration stopped at the wrong position");
    Check(model.catalogInfos == model.automaticReleases + model.explicitReleases &&
          model.explicitReleases == (expected ? 1u : 0u), "catalog context ownership mismatch");
    Check(model.trustVerifies == model.trustCloses, "WinTrust state was not closed");
    Check(checks.size() == model.catalogs.size(), "invalid scenario expectations");
    size_t index = 0;
    for (unsigned count : checks)
        Check(model.catalogs[index++].checks == count, "unexpected catalog verification count");
    if (algorithms == 1) Check(model.packageLookups == 0, "package fallback followed a trusted catalog");
    else Check(model.packageLookups != 0, "package fallback was skipped");
    std::cout << name << ": OK\n";
}

} // анонимное пространство имён

int main() {
    wchar_t module[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, module, static_cast<DWORD>(std::size(module)));
    Fixture::Check(length > 0 && length < std::size(module), "test executable path not found");
    // Собственный EXE открывается только для чтения; доверие задаёт изолированная модель.
    const std::wstring path(module, length);
    Run(path, "valid_first", {{true}, {false}}, true, 1, 1, {1, 0});
    Run(path, "invalid_first_valid_second", {{false}, {true}}, true, 1, 2, {1, 1});
    Run(path, "catalog_info_failed_then_valid", {{false, false}, {true}}, true, 1, 2, {0, 1});
    Run(path, "valid_third", {{false}, {false}, {true}}, true, 1, 3, {1, 1, 1});
    Run(path, "all_invalid", {{false}, {false}, {false}}, false, 2, 8, {2, 2, 2});
    Run(path, "all_catalog_info_failed", {{false, false}, {false, false}}, false, 2, 6, {0, 0});
    Run(path, "no_catalogs", {}, false, 2, 2, {});
    Run(path, "legacy_algorithm_fallback", {{true, true, true}}, true, 2, 3, {2});
    std::cout << "file signature catalog tests passed\n";
    return 0;
}
