#pragma once
#include "SocksProxy.h"
#include "ServiceControl.h"
#include <shellapi.h>
#include <memory>
#include <thread>

namespace SocksProxyTests {
namespace {
unsigned sequence = 0;
unsigned launches = 0, reads = 0;
DWORD launchError = ERROR_SUCCESS, addressError = ERROR_SUCCESS;
bool signalReady = true;
HANDLE launchObserved = nullptr;

AppSocksSetting Setting() {
    AppSocksSetting setting;
    setting.appPath = LR"(C:\SocksProxyTests\application.exe)";
    setting.endpoint = L"fx-socks-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                       std::to_wstring(++sequence) + L".example:1080";
    return setting;
}

std::wstring EventName(const AppSocksSetting& setting, bool stop = false) {
    std::wstring name;
    Check(SocksProxy::InterfaceName(setting, name), "cannot build test interface name");
    return std::wstring(stop ? L"Global\\WintunSocks.Stop." : L"Global\\WintunSocks.Completed.") + name;
}

DWORD Launch(const AppSocksSetting& setting, HANDLE&) {
    ++launches;
    if (launchObserved) SetEvent(launchObserved);
    if (launchError) return launchError;
    if (signalReady) {
        HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, EventName(setting).c_str());
        Check(event && SetEvent(event), "fixture cannot publish readiness");
        CloseHandle(event);
    }
    return ERROR_SUCCESS;
}

DWORD Read(const std::wstring&, bool ipv6, SocksProxy::Addresses& addresses) {
    ++reads;
    addresses.v4 = {10, 23, 45, 67};
    if (ipv6) addresses.v6[0] = 0xfd;
    return addressError;
}

struct Hooks {
    SocksProxy::PrepareHooks hooks{Launch, Read, 5};
    Hooks() {
        launches = reads = 0;
        launchError = addressError = ERROR_SUCCESS;
        signalReady = true;
        SocksProxy::SetPrepareHooks(&hooks);
    }
    ~Hooks() { SocksProxy::SetPrepareHooks(nullptr); }
};

void TestNamesAndArguments() {
    std::wstring name;
    const auto plainName = [&](const std::wstring& endpoint) {
        AppSocksSetting setting;
        setting.endpoint = endpoint;
        return SocksProxy::InterfaceName(setting, name);
    };
    Check(plainName(L"192.168.219.144:010826") && name == L"192_168_219_144_10826",
          "IPv4 alias differs from wintun");
    Check(plainName(L"socks5://[fe80::1%12]:1080") && name == L"fe80__1_12_1080",
          "scoped IPv6 alias differs from wintun");
    Check(plainName(L"Proxy-Name.EXAMPLE:1080") && name == L"proxy-name_example_1080",
          "hostname alias was not normalized like wintun");
    Check(plainName(L"socks5://[FE80::ABCD%12]:01080") && name == L"fe80__abcd_12_1080",
          "IPv6 hexadecimal case changed the named event");
    for (const auto* prefix : {L"", L"socks5://"}) {
        Check(plainName(prefix + std::wstring(100, L'a') + L":65535") &&
              name == std::wstring(100, L'a') + L"_65535",
              "maximum host length was rejected or included the scheme and port");
        Check(!plainName(prefix + std::wstring(101, L'a') + L":1080"),
              "host longer than the tunnel name limit was accepted");
        Check(plainName(prefix + std::wstring(50, L'я') + L":1080") &&
              name == std::wstring(100, L'_') + L"_1080",
              "maximum UTF-8 host length was rejected");
        Check(!plainName(prefix + std::wstring(51, L'я') + L":1080"),
              "host length was measured in UTF-16 units instead of UTF-8 bytes");
    }
    Check(plainName(L"я.example:1080") && name == L"___example_1080",
          "alias sanitation did not operate on UTF-8 bytes");
    for (const auto* endpoint : {L"", L"host", L"host:0", L"host:65536", L"host:-1", L"host:12x",
          L"2001:db8::1:1080", L"[::1]:1080/", L"[::1%zone]:1080", L"[::1%0]:1080", L"host:1080 --ipv6"})
        Check(!plainName(endpoint), "invalid proxy endpoint was accepted");
    auto setting = Setting();
    setting.endpoint = L"[::1]:1080";
    setting.ipv6 = true;
    setting.username = L"a user\\\"end\\";
    setting.password = L"not-on-command-line";
    Check(SocksProxy::Valid(setting), "valid authentication was rejected");
    const auto command = SocksProxy::Arguments(setting);
    Check(command.find(setting.password) == command.npos, "password leaked into command line");
    int count = 0;
    auto argv = CommandLineToArgvW((L"application " + command).c_str(), &count);
    Check(argv && count == 8 && std::wstring(argv[1]) == L"--proxy" &&
          std::wstring(argv[2]) == setting.endpoint && std::wstring(argv[3]) == L"--ipv6" &&
          std::wstring(argv[5]) == setting.username && std::wstring(argv[6]) == L"--password-env",
          "Windows command-line escaping damaged SOCKS options");
    LocalFree(argv);
    setting.password.clear();
    Check(!SocksProxy::Valid(setting), "incomplete credentials were accepted");
    setting.username.clear();
    setting.password.assign(256, L'x');
    Check(!SocksProxy::Valid(setting), "oversized authentication was accepted");
    setting.username = L"user";
    Check(!SocksProxy::Valid(setting), "oversized password with a username was accepted");
    setting.password = L"password";
    setting.username.assign(256, L'u');
    Check(!SocksProxy::Valid(setting), "oversized username was accepted");
    setting.username = std::wstring(L"u\0ser", 5);
    Check(!SocksProxy::Valid(setting), "embedded NUL in a username was accepted");
    setting.username = L"user";
    setting.password = std::wstring(L"pass\0word", 9);
    Check(!SocksProxy::Valid(setting), "embedded NUL in a password was accepted");
    setting.password.assign(128, L'я');
    Check(!SocksProxy::Valid(setting), "UTF-8 password length was measured in UTF-16 units");
}

void TestCredentialNames() {
    auto setting = Setting();
    setting.endpoint = L"127.0.0.1:1234";
    struct Credentials { const wchar_t* username; const wchar_t* password; const wchar_t* checksum4; const wchar_t* checksum6; };
    std::wstring name;
    // Те же независимые CRC32-векторы проверяются в wintun и Python-оснастке.
    for (const auto& credentials : std::array{
            Credentials{L"user", L"password", L"6E081DCC", L"190F2D5A"},
            Credentials{L"user2", L"password", L"B5C28F2B", L"C2C5BFBD"},
            Credentials{L"user", L"password2", L"675158F5", L"10566863"},
            Credentials{L"ab", L"c", L"DB092C08", L"AC0E1C9E"},
            Credentials{L"a", L"bc", L"A9D437AD", L"DED3073B"},
            Credentials{L"имя", L"пароль", L"E4B7A54E", L"93B095D8"},
            Credentials{L"🔑", L"🔒", L"2CC6110C", L"5BC1219A"},
            Credentials{L"user", L"", L"3E6ECFB7", L"4969FF21"},
            Credentials{L"", L"password", L"AA242B58", L"DD231BCE"}}) {
        setting.username = credentials.username;
        setting.password = credentials.password;
        for (bool ipv6 : {false, true}) {
            setting.ipv6 = ipv6;
            Check(SocksProxy::InterfaceName(setting, name) && name == std::wstring(L"127_0_0_1_1234_") +
                  (ipv6 ? credentials.checksum6 : credentials.checksum4),
                  "credential/IPv6 suffix differs from wintun CRC32/IEEE");
        }
    }
    setting.username.assign(255, L'u');
    setting.password.assign(255, L'p');
    for (bool ipv6 : {false, true}) {
        setting.ipv6 = ipv6;
        const std::wstring suffix = ipv6 ? L"_1518F7D0" : L"_621FC746";
        setting.endpoint = L"127.0.0.1:1234";
        Check(SocksProxy::Valid(setting) && SocksProxy::InterfaceName(setting, name) && name == L"127_0_0_1_1234" + suffix,
              "full SOCKS credential lengths were not included in the alias");
        setting.endpoint = std::wstring(100, L'a') + L":65535";
        Check(SocksProxy::Valid(setting) && SocksProxy::InterfaceName(setting, name) &&
              name == std::wstring(100, L'a') + L"_65535" + suffix,
              "maximum host length removed the port or identity suffix");
        setting.endpoint = L"socks5://[fe80::1%12]:01080";
        Check(SocksProxy::InterfaceName(setting, name) && name == L"fe80__1_12_1080" + suffix,
              "IPv6 transport did not include the identity suffix");
        setting.endpoint = L"я.example:1080";
        Check(SocksProxy::InterfaceName(setting, name) && name == L"___example_1080" + suffix,
              "Unicode hostname or credentials changed alias compatibility");
    }
    setting.username.clear();
    setting.password.clear();
    setting.ipv6 = false;
    Check(SocksProxy::InterfaceName(setting, name) && name == L"___example_1080",
          "empty credentials and disabled IPv6 changed an unauthenticated alias");
    setting.ipv6 = true;
    Check(SocksProxy::InterfaceName(setting, name) && name == L"___example_1080_8846E984",
          "enabled IPv6 without credentials did not append its CRC32 suffix");
}

void TestReadiness() {
    Hooks hooks;
    auto setting = Setting();
    SocksProxy::Addresses addresses;
    Check(SocksProxy::Prepare(setting, nullptr, addresses) == ERROR_SUCCESS && launches == 1 && reads == 1 &&
          addresses.v4[0] == 10, "new Completed event did not launch and await readiness");
    HANDLE leaked = OpenEventW(SYNCHRONIZE, FALSE, EventName(setting).c_str());
    Check(!leaked, "Completed handle leaked after launch");
    setting = Setting();
    HANDLE existing = CreateEventW(nullptr, TRUE, TRUE, EventName(setting).c_str());
    Check(existing != nullptr, "cannot create ready fixture event");
    Check(SocksProxy::Prepare(setting, nullptr, addresses) == ERROR_SUCCESS && launches == 1 && reads == 2 &&
          WaitForSingleObject(existing, 0) == WAIT_OBJECT_0,
          "existing readiness event was reset or proxy launched again");
    ResetEvent(existing);
    Check(SocksProxy::Prepare(setting, nullptr, addresses) == ERROR_TIMEOUT && launches == 1 && reads == 2 &&
          WaitForSingleObject(existing, 0) == WAIT_TIMEOUT,
          "unsignaled existing event was treated as readiness");
    HANDLE cancel = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    Check(SocksProxy::Prepare(setting, cancel, addresses) == ERROR_CANCELLED,
          "startup wait ignored cancellation");
    CloseHandle(cancel);
    CloseHandle(existing);
    setting = Setting();
    launchError = ERROR_FILE_NOT_FOUND;
    Check(SocksProxy::Prepare(setting, nullptr, addresses) == ERROR_FILE_NOT_FOUND,
          "launch failure was hidden");
    Check(!OpenEventW(SYNCHRONIZE, FALSE, EventName(setting).c_str()), "event leaked after launch failure");
    launchError = ERROR_SUCCESS;
    addressError = ERROR_ADDRESS_NOT_ASSOCIATED;
    Check(SocksProxy::Prepare(Setting(), nullptr, addresses) == ERROR_ADDRESS_NOT_ASSOCIATED,
          "missing interface addresses were hidden");
}

void TestEndpointLengthIsolation() {
    for (bool authenticated : {false, true}) for (bool ipv6 : {false, true}) {
        Hooks hooks;
        auto setting = Setting();
        const auto hostLength = setting.endpoint.find(L':');
        setting.endpoint.insert(hostLength, 100 - hostLength, L'a');
        setting.ipv6 = ipv6;
        if (authenticated) {
            setting.username = L"user";
            setting.password = L"password";
        }
        HANDLE ready = CreateEventW(nullptr, TRUE, TRUE, EventName(setting).c_str());
        HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, EventName(setting, true).c_str());
        Check(ready && stop, "cannot create maximum-length tunnel fixtures");
        for (const auto* prefix : {L"", L"socks5://"}) {
            auto longer = setting;
            longer.appPath += L".second.exe";
            longer.endpoint.insert(100, 1, L'b');
            longer.endpoint.insert(0, prefix);
            SocksProxy::Addresses addresses;
            addresses.v4 = {1, 2, 3, 4};
            Check(!SocksProxy::Valid(longer) &&
                  SocksProxy::Prepare(longer, nullptr, addresses) == ERROR_INVALID_PARAMETER &&
                  launches == 0 && reads == 0 && addresses.v4 == std::array<uint8_t, 4>{1, 2, 3, 4},
                  "oversized endpoint reused the truncated tunnel or changed source addresses");
            SocksProxy::Stop(longer);
            Check(WaitForSingleObject(ready, 0) == WAIT_OBJECT_0 &&
                  WaitForSingleObject(stop, 0) == WAIT_TIMEOUT,
                  "oversized endpoint changed another tunnel's readiness or stopped it");
        }
        CloseHandle(stop);
        CloseHandle(ready);
    }
}

void TestReadinessTimeout() {
    Hooks hooks;
    static DWORD observedTimeout = 0;
    hooks.hooks.waitForReady = [](DWORD count, const HANDLE* handles, DWORD timeoutMs) {
        observedTimeout = timeoutMs;
        // Проверяем настоящий тайм-аут без минутного ожидания в тесте.
        return WaitForMultipleObjects(count, handles, FALSE, 0);
    };
    const auto previousMode = FirewallX::RunMode();
    for (auto mode : {FirewallX::Mode::Desktop, FirewallX::Mode::Service}) {
        FirewallX::g_runMode = mode;
        SocksProxy::Addresses addresses;
        const DWORD error = SocksProxy::Prepare(Setting(), nullptr, addresses);
        FirewallX::g_runMode = previousMode;
        Check(error == ERROR_SUCCESS && observedTimeout == (mode == FirewallX::Mode::Service ? 120000u : 60000u),
              "SOCKS readiness timeout does not match the process run mode");
    }
}

void TestCaseInsensitiveTunnel() {
    for (bool authenticated : {false, true}) for (bool ipv6 : {false, true}) {
        Hooks hooks;
        auto setting = Setting();
        setting.ipv6 = ipv6;
        if (authenticated) {
            setting.username = L"user";
            setting.password = L"password";
        }
        auto mixedCase = setting;
        for (wchar_t& c : mixedCase.endpoint)
            if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(c - L'a' + L'A');
        mixedCase.endpoint = L"socks5://" + mixedCase.endpoint;
        HANDLE ready = CreateEventW(nullptr, TRUE, TRUE, EventName(setting).c_str());
        HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, EventName(setting, true).c_str());
        Check(ready && stop, "cannot create canonical-case tunnel fixtures");
        SocksProxy::Addresses addresses;
        Check(SocksProxy::Prepare(mixedCase, nullptr, addresses) == ERROR_SUCCESS && launches == 0 && reads == 1,
              "hostname case started another proxy instead of reusing canonical readiness");
        SocksProxy::Stop(mixedCase);
        Check(WaitForSingleObject(stop, 0) == WAIT_OBJECT_0 && WaitForSingleObject(ready, 0) == WAIT_OBJECT_0,
              "hostname case changed the Stop event or damaged readiness");
        CloseHandle(stop);
        CloseHandle(ready);
    }
}

void TestCredentialIsolation() {
    Hooks hooks;
    const auto plain = Setting();
    auto first = plain;
    first.username = L"user";
    first.password = L"password";
    auto second = first;
    second.password = L"password2";
    auto third = first;
    third.username = L"user2";
    HANDLE plainReady = CreateEventW(nullptr, TRUE, TRUE, EventName(plain).c_str());
    HANDLE firstReady = CreateEventW(nullptr, TRUE, TRUE, EventName(first).c_str());
    Check(plainReady && firstReady, "cannot create isolated readiness fixtures");
    SocksProxy::Addresses addresses;
    Check(SocksProxy::Prepare(first, nullptr, addresses) == ERROR_SUCCESS && launches == 0,
          "matching credentials did not reuse their existing tunnel");
    auto shared = first;
    shared.appPath += L".second.exe";
    Check(SocksProxy::Prepare(shared, nullptr, addresses) == ERROR_SUCCESS && launches == 0,
          "application path incorrectly separated identical tunnel settings");
    Check(SocksProxy::Prepare(second, nullptr, addresses) == ERROR_SUCCESS && launches == 1,
          "different password reused another tunnel instead of launching its own");
    Check(SocksProxy::Prepare(third, nullptr, addresses) == ERROR_SUCCESS && launches == 2,
          "different username reused another tunnel instead of launching its own");
    Check(WaitForSingleObject(plainReady, 0) == WAIT_OBJECT_0 &&
          WaitForSingleObject(firstReady, 0) == WAIT_OBJECT_0,
          "new credentials changed another tunnel's readiness");
    std::array<HANDLE, 3> stops{
        CreateEventW(nullptr, TRUE, FALSE, EventName(plain, true).c_str()),
        CreateEventW(nullptr, TRUE, FALSE, EventName(first, true).c_str()),
        CreateEventW(nullptr, TRUE, FALSE, EventName(second, true).c_str())};
    Check(stops[0] && stops[1] && stops[2], "cannot create isolated Stop fixtures");
    RuleStore store;
    store.SetAppInterfaceHandler([](const auto&, uint64_t) { return true; }, [] { return true; });
    store.SetAppSourceHandler([](const auto&, const auto&) { return ERROR_SUCCESS; });
    first.enabled = second.enabled = true;
    second.appPath += L".different-credentials.exe";
    std::wstring error;
    Check(store.SetSocksProxy(first, &addresses, error) && store.SetSocksProxy(second, &addresses, error),
          "different credentials for one endpoint could not be enabled independently");
    second.enabled = false;
    Check(store.SetSocksProxy(second, nullptr, error) && store.GetSocksProxy(first.appPath).enabled &&
          WaitForSingleObject(stops[0], 0) == WAIT_TIMEOUT &&
          WaitForSingleObject(stops[1], 0) == WAIT_TIMEOUT &&
          WaitForSingleObject(stops[2], 0) == WAIT_OBJECT_0,
          "disabling credentials stopped another tunnel for the same endpoint");
    SocksProxy::Stop(first);
    Check(WaitForSingleObject(stops[0], 0) == WAIT_TIMEOUT && WaitForSingleObject(stops[1], 0) == WAIT_OBJECT_0,
          "authenticated Stop signaled the unauthenticated tunnel");
    SocksProxy::Stop(plain);
    Check(WaitForSingleObject(stops[0], 0) == WAIT_OBJECT_0, "unauthenticated Stop lost its legacy name");
    for (HANDLE event : stops) CloseHandle(event);
    CloseHandle(firstReady);
    CloseHandle(plainReady);
}

void TestIpv6Isolation() {
    for (bool authenticated : {false, true}) for (bool firstIpv6 : {false, true}) {
        Hooks hooks;
        auto first = Setting();
        first.ipv6 = firstIpv6;
        if (authenticated) {
            first.username = L"user";
            first.password = L"password";
        }
        auto second = first;
        second.ipv6 = !firstIpv6;
        second.appPath += L".other-ipv6.exe";
        HANDLE firstReady = CreateEventW(nullptr, TRUE, TRUE, EventName(first).c_str());
        HANDLE secondReady = CreateEventW(nullptr, TRUE, FALSE, EventName(second).c_str());
        Check(firstReady && secondReady, "cannot create IPv6-isolated readiness fixtures");
        SocksProxy::Addresses firstAddresses, secondAddresses;
        Check(SocksProxy::Prepare(second, nullptr, secondAddresses) == ERROR_TIMEOUT && launches == 0 && reads == 0 &&
              WaitForSingleObject(secondReady, 0) == WAIT_TIMEOUT,
              "another IPv6 mode's readiness bypassed this tunnel's unsignaled event");
        CloseHandle(secondReady);
        Check(SocksProxy::Prepare(first, nullptr, firstAddresses) == ERROR_SUCCESS && launches == 0 && reads == 1,
              "matching IPv6 settings did not reuse their existing tunnel");
        Check(SocksProxy::Prepare(second, nullptr, secondAddresses) == ERROR_SUCCESS && launches == 1 && reads == 2 &&
              firstAddresses.v6[0] == (firstIpv6 ? 0xfd : 0) &&
              secondAddresses.v6[0] == (firstIpv6 ? 0 : 0xfd),
              "different IPv6 settings reused the wrong tunnel or read the wrong address families");
        Check(WaitForSingleObject(firstReady, 0) == WAIT_OBJECT_0,
              "starting another IPv6 mode changed the existing tunnel's readiness");
        std::array<HANDLE, 2> stops{
            CreateEventW(nullptr, TRUE, FALSE, EventName(first, true).c_str()),
            CreateEventW(nullptr, TRUE, FALSE, EventName(second, true).c_str())};
        Check(stops[0] && stops[1], "cannot create IPv6-isolated Stop fixtures");
        RuleStore store;
        std::unordered_map<std::wstring, SocksProxy::Addresses> sources;
        store.SetAppInterfaceHandler([](const auto&, uint64_t) { return true; }, [] { return true; });
        store.SetAppSourceHandler([&](const auto& path, const auto& addresses) {
            sources[path] = addresses;
            return ERROR_SUCCESS;
        });
        first.enabled = second.enabled = true;
        std::wstring error;
        Check(store.SetSocksProxy(first, &firstAddresses, error) &&
              store.SetSocksProxy(second, &secondAddresses, error),
              "different IPv6 settings could not be enabled independently");
        second.enabled = false;
        Check(store.SetSocksProxy(second, nullptr, error) && store.GetSocksProxy(first.appPath).enabled &&
              WaitForSingleObject(stops[0], 0) == WAIT_TIMEOUT && WaitForSingleObject(stops[1], 0) == WAIT_OBJECT_0 &&
              sources[first.appPath].v4 == firstAddresses.v4 && sources[first.appPath].v6 == firstAddresses.v6 &&
              sources[second.appPath].v4 == SocksProxy::Addresses{}.v4 &&
              sources[second.appPath].v6 == SocksProxy::Addresses{}.v6,
              "disabling one IPv6 mode did not stop its tunnel or changed the other application's sources");
        first.enabled = false;
        Check(store.SetSocksProxy(first, nullptr, error) && WaitForSingleObject(stops[0], 0) == WAIT_OBJECT_0,
              "the remaining IPv6 mode did not stop its own tunnel");
        for (HANDLE event : stops) CloseHandle(event);
        CloseHandle(firstReady);
    }
}

void TestSharedTunnelLifetime() {
    wchar_t executable[32768]{};
    Check(GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable))) != 0,
          "cannot locate the shared-tunnel test executable");
    for (bool authenticated : {false, true}) for (bool ipv6 : {false, true}) {
        // Отключение, удаление приложения и очистка отсутствующих EXE используют
        // один туннель, пока остаётся хотя бы одна включённая настройка.
        for (unsigned operation = 0; operation < 3; ++operation) {
            auto first = Setting();
            first.enabled = true;
            first.ipv6 = ipv6;
            if (authenticated) {
                first.username = L"shared-user";
                first.password = L"shared-password";
            }
            auto second = first;
            second.appPath = executable;
            std::wstring host = first.endpoint.substr(0, first.endpoint.find(L':'));
            for (wchar_t& c : host)
                if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(c - L'a' + L'A');
            second.endpoint = L"socks5://" + host + L":01080";
            HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, EventName(first, true).c_str());
            Check(stop != nullptr, "cannot create shared-tunnel Stop fixture");
            RuleStore store;
            std::unordered_map<std::wstring, SocksProxy::Addresses> sources;
            store.SetAppInterfaceHandler([](const auto&, uint64_t) { return true; }, [] { return true; });
            store.SetAppSourceHandler([&](const auto& path, const auto& addresses) {
                sources[path] = addresses;
                return ERROR_SUCCESS;
            });
            SocksProxy::Addresses addresses;
            addresses.v4 = {10, 2, 3, 4};
            if (ipv6) addresses.v6[0] = 0xfd;
            std::wstring error;
            Check(store.SetSocksProxy(first, &addresses, error) && store.SetSocksProxy(second, &addresses, error),
                  "cannot enable applications sharing a tunnel");
            if (operation == 0) {
                first.enabled = false;
                Check(store.SetSocksProxy(first, nullptr, error), "cannot disable the first shared application");
            } else if (operation == 1) {
                store.RemoveApp(FoldCaseCopy(first.appPath));
            } else {
                Check(store.RemoveMissingApps() == 1, "missing-app cleanup removed the wrong shared application");
            }
            Check(WaitForSingleObject(stop, 0) == WAIT_TIMEOUT &&
                  store.GetSocksProxy(second.appPath).enabled &&
                  sources[first.appPath].v4 == SocksProxy::Addresses{}.v4 &&
                  sources[first.appPath].v6 == SocksProxy::Addresses{}.v6 &&
                  sources[second.appPath].v4 == addresses.v4 && sources[second.appPath].v6 == addresses.v6,
                  "removing one application stopped the shared tunnel or cleared another application's sources");
            if (operation == 0) {
                second.enabled = false;
                Check(store.SetSocksProxy(second, nullptr, error), "cannot disable the last shared application");
            } else {
                store.RemoveApp(second.appPath);
            }
            Check(WaitForSingleObject(stop, 0) == WAIT_OBJECT_0 &&
                  sources[second.appPath].v4 == SocksProxy::Addresses{}.v4 &&
                  sources[second.appPath].v6 == SocksProxy::Addresses{}.v6,
                  "the last application did not stop the unused shared tunnel");
            CloseHandle(stop);
        }
    }
}

void TestStorageAndPolicies() {
    RuleDbStorageTests::Database database;
    RuleStore store;
    std::wstring error;
    Check(store.AttachDatabase(database.path, error), "cannot attach SOCKS database fixture");
    // Хранилище без активного транспорта не запускает процессы при изменении БД.
    std::vector<uint64_t> interfaces;
    std::vector<SocksProxy::Addresses> sources;
    DWORD sourceError = ERROR_SUCCESS;
    store.SetAppInterfaceHandler([&](const auto&, uint64_t luid) { interfaces.push_back(luid); return true; }, [] { return true; });
    store.SetAppSourceHandler([&](const auto&, const auto& addresses) { sources.push_back(addresses); return sourceError; });
    auto setting = Setting();
    setting.username = L"имя";
    setting.password = L"plaintext-password";
    setting.ipv6 = true;
    Check(store.SetPreferredInterface(setting.appPath, L"previous-interface", true), "cannot seed preferred interface");
    Check(store.SetSocksProxy(setting, nullptr, error), "cannot save disabled SOCKS fields");
    Check(database.Text("SELECT password FROM app_socks;") == "plaintext-password", "password was not stored as plain text");
    const auto ruleCount = store.Count();
    SocksProxy::Addresses addresses;
    addresses.v4 = {10, 2, 3, 4};
    addresses.v6[0] = 0xfd;
    setting.enabled = true;
    sourceError = ERROR_ACCESS_DENIED;
    Check(!store.SetSocksProxy(setting, &addresses, error) && !store.GetSocksProxy(setting.appPath).enabled &&
          store.GetPreferredInterface(setting.appPath) == L"previous-interface" && store.GetBlockOtherInterfaces(setting.appPath),
          "failed source policy changed saved settings");
    Check(sources.size() == 2 && sources.back().v4 == SocksProxy::Addresses{}.v4,
          "partial source application was not rolled back");
    sourceError = ERROR_SUCCESS;
    database.Exec("CREATE TRIGGER reject_socks BEFORE INSERT ON app_socks BEGIN SELECT RAISE(ABORT, 'fixture'); END;");
    Check(!store.SetSocksProxy(setting, &addresses, error) && !store.GetSocksProxy(setting.appPath).enabled &&
          store.GetPreferredInterface(setting.appPath) == L"previous-interface" &&
          database.Scalar("SELECT enabled FROM app_socks;") == 0,
          "database failure did not roll back settings and driver policy");
    database.Exec("DROP TRIGGER reject_socks;");
    Check(store.SetSocksProxy(setting, &addresses, error) && store.GetSocksProxy(setting.appPath).enabled &&
          store.GetPreferredInterface(setting.appPath).empty() && !store.GetBlockOtherInterfaces(setting.appPath) &&
          sources.back().v6[0] == 0xfd, "successful enable did not replace preferred interface");
    Check(!store.SetPreferredInterface(setting.appPath, L"forbidden-interface"), "enabled SOCKS allowed an interface preference");
    auto modified = setting;
    modified.endpoint = L"other.example:1080";
    Check(!store.SetSocksProxy(modified, &addresses, error), "enabled proxy fields were editable");
    const auto beforeSources = sources.size();
    const auto beforeInterfaces = interfaces.size();
    modified = setting;
    modified.blockOtherInterfaces = false;
    database.Exec("CREATE TRIGGER reject_flag BEFORE INSERT ON app_socks BEGIN SELECT RAISE(ABORT, 'fixture'); END;");
    Check(!store.SetSocksProxy(modified, nullptr, error) && store.GetSocksProxy(setting.appPath) == setting &&
          store.preferredInterfaceConds() && database.Scalar("SELECT block_other_interfaces FROM app_socks;") == 1 &&
          sources.size() == beforeSources && interfaces.size() == beforeInterfaces,
          "failed block-flag save changed SOCKS restrictions or driver policies");
    database.Exec("DROP TRIGGER reject_flag;");
    for (bool block : {false, true}) {
        setting.blockOtherInterfaces = block;
        const auto version = store.version();
        Check(store.SetSocksProxy(setting, nullptr, error) && store.GetSocksProxy(setting.appPath) == setting &&
              store.version() != version && store.preferredInterfaceConds() == block &&
              database.Scalar("SELECT block_other_interfaces FROM app_socks;") == static_cast<int>(block) &&
              sources.size() == beforeSources && interfaces.size() == beforeInterfaces,
              "changing the saved SOCKS block flag changed proxy policies or retained restrictions");
        RuleStore service;
        Check(service.LoadOnce(database.path, error) && service.GetSocksProxy(setting.appPath) == setting &&
              service.Count() == ruleCount && service.preferredInterfaceConds() == block,
              "service did not load complete SOCKS settings and interface restrictions");
    }
    HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, EventName(setting, true).c_str());
    setting.enabled = false;
    Check(store.SetSocksProxy(setting, nullptr, error) && WaitForSingleObject(stop, 0) == WAIT_OBJECT_0 &&
          sources.back().v4 == SocksProxy::Addresses{}.v4 && sources.back().v6 == SocksProxy::Addresses{}.v6,
          "disable did not clear both sources and signal Stop");
    CloseHandle(stop);
    store.RemoveApp(setting.appPath);
    Check(database.Scalar("SELECT COUNT(*) FROM app_socks;") == 0, "application removal retained SOCKS settings");
}

void TestEditorRollbackStorage() {
    RuleDbStorageTests::Database database;
    RuleStore store;
    std::wstring error;
    Check(store.AttachDatabase(database.path, error), "cannot attach editor rollback database");
    SocksProxy::Addresses sources;
    unsigned sourceCalls = 0;
    DWORD sourceError = ERROR_SUCCESS;
    store.SetAppInterfaceHandler([](const auto&, uint64_t) { return true; }, [] { return true; });
    store.SetAppSourceHandler([&](const auto&, const auto& addresses) {
        ++sourceCalls;
        sources = addresses;
        return sourceError;
    });
    auto original = Setting();
    original.ipv6 = true;
    Check(store.SetSocksProxy(original, nullptr, error) &&
          store.SetPreferredInterface(original.appPath, L"original interface", true),
          "cannot seed original editor settings");
    auto changed = original;
    changed.enabled = true;
    changed.endpoint = L"changed-" + changed.endpoint;
    SocksProxy::Addresses addresses;
    addresses.v4 = {10, 2, 3, 4};
    addresses.v6[0] = 0xfd;
    Check(store.SetSocksProxy(changed, &addresses, error), "cannot apply editor preview");
    HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, EventName(changed, true).c_str());
    Check(stop != nullptr, "cannot observe rollback Stop");
    const auto before = sourceCalls;
    database.Exec("CREATE TRIGGER reject_rollback BEFORE INSERT ON app_socks BEGIN SELECT RAISE(ABORT, 'fixture'); END;");
    Check(!store.RestoreSocksProxy(original, L"original interface", true, nullptr, error) && !error.empty() &&
          store.GetSocksProxy(original.appPath) == changed && store.GetPreferredInterface(original.appPath).empty() &&
          database.Scalar("SELECT enabled FROM app_socks;") == 1 && sourceCalls == before &&
          WaitForSingleObject(stop, 0) == WAIT_TIMEOUT, "failed rollback changed policies, settings or tunnel lifetime");
    database.Exec("DROP TRIGGER reject_rollback;");
    Check(store.RestoreSocksProxy(original, L"original interface", true, nullptr, error) &&
          store.GetSocksProxy(original.appPath) == original &&
          store.GetPreferredInterface(original.appPath) == L"original interface" && store.GetBlockOtherInterfaces(original.appPath) &&
          database.Scalar("SELECT enabled FROM app_socks;") == 0 &&
          sources.v4 == SocksProxy::Addresses{}.v4 && sources.v6 == SocksProxy::Addresses{}.v6 &&
          WaitForSingleObject(stop, 0) == WAIT_OBJECT_0, "rollback retry did not restore all original settings");
    CloseHandle(stop);

    // Отмена первой настройки возвращает отсутствие записи, а не пустую строку в БД.
    AppSocksSetting empty;
    empty.appPath = original.appPath;
    Check(store.RestoreSocksProxy(empty, L"", false, nullptr, error) &&
          database.Scalar("SELECT COUNT(*) FROM app_socks;") == 0, "empty rollback left a new SOCKS database entry");
    original.enabled = true;
    sourceError = ERROR_ACCESS_DENIED;
    Check(!store.RestoreSocksProxy(original, L"", false, &addresses, error) &&
          store.GetSocksProxy(original.appPath) == empty && database.Scalar("SELECT COUNT(*) FROM app_socks;") == 0,
          "source failure during rollback retained a committed enabled setting");
    sourceError = ERROR_SUCCESS;
    Check(store.RestoreSocksProxy(original, L"", false, &addresses, error) &&
          store.GetSocksProxy(original.appPath) == original && sources.v4 == addresses.v4 && sources.v6 == addresses.v6,
          "enabled rollback could not be retried after a source failure");
    stop = CreateEventW(nullptr, TRUE, FALSE, EventName(original, true).c_str());
    auto disabled = original;
    disabled.enabled = false;
    Check(stop && store.SetSocksProxy(disabled, nullptr, error, false) && WaitForSingleObject(stop, 0) == WAIT_TIMEOUT,
          "editor preview did not defer original tunnel shutdown");
    store.StopUnusedSocksProxy(original);
    Check(WaitForSingleObject(stop, 0) == WAIT_OBJECT_0, "confirmed disable did not release the retained original tunnel");
    CloseHandle(stop);
}

void TestReloadSourcePolicies() {
    Hooks hooks;
    // Сохранённые адреса применяем явно; worker не должен запускать настоящий
    // прокси и скрывать ошибку очистки повторным применением source-политики.
    launchError = ERROR_FILE_NOT_FOUND;
    for (bool attached : {false, true}) {
        for (bool inactive : {false, true}) {
            // Отключённая строка, удалённая строка, ошибка чтения и переход на LUID.
            for (unsigned change = 0; change < 4; ++change) {
                if (attached && change == 2) continue;
                RuleDbStorageTests::Database database;
                std::wstring error;
                std::mutex policyMutex;
                struct Policy {
                    SocksProxy::Addresses sources;
                    uint64_t luid = 0;
                    unsigned resets = 0;
                };
                std::unordered_map<std::wstring, Policy> policies;
                auto first = Setting();
                first.enabled = first.ipv6 = true;
                auto retained = first;
                retained.appPath += L".retained.exe";
                RuleStore store;
                const auto reload = [&](const std::wstring& path) {
                    return attached ? store.AttachDatabase(path, error) : store.LoadOnce(path, error);
                };
                Check(reload(database.path), "cannot attach source-policy reload fixture");
                store.SetAppInterfaceHandler([&](const auto& path, uint64_t luid) {
                    std::lock_guard lock(policyMutex);
                    auto& policy = policies[FoldCaseCopy(path)];
                    // По контракту драйвера SetAppInterface снимает оба source-семейства.
                    policy.sources = {};
                    policy.luid = luid;
                    if (!luid) ++policy.resets;
                    return true;
                }, [] { return true; });
                store.SetAppSourceHandler([&](const auto& path, const auto& addresses) {
                    std::lock_guard lock(policyMutex);
                    auto& policy = policies[FoldCaseCopy(path)];
                    policy.sources = addresses;
                    policy.luid = 0;
                    return ERROR_SUCCESS;
                });
                const auto policyFor = [&](const std::wstring& path) {
                    std::lock_guard lock(policyMutex);
                    return policies[FoldCaseCopy(path)];
                };
                SocksProxy::Addresses addresses;
                addresses.v4 = {10, 2, 3, 4};
                addresses.v6[0] = 0xfd;
                Check(store.SetSocksProxy(first, &addresses, error) && store.SetSocksProxy(retained, &addresses, error),
                      "cannot seed active source policies before reload");
                if (!inactive) store.SetAppInterfacesActive(true);
                const auto before = policyFor(first.appPath);
                std::vector<AppSocksSetting> settings{retained};
                settings.front().appPath = FoldCaseCopy(retained.appPath);
                std::vector<AppInterfaceSetting> interfaces;
                if (change != 1) {
                    auto disabled = first;
                    disabled.enabled = false;
                    settings.push_back(std::move(disabled));
                }
                if (change == 3) interfaces.push_back({first.appPath, TestInterface().name, false});
                {
                    RuleDb writer;
                    Check(writer.Open(database.path, error) && writer.SaveAll({}, error, {}, interfaces, settings),
                          "cannot update source-policy reload fixture");
                }
                HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, EventName(first, true).c_str());
                Check(stop != nullptr, "cannot observe proxy Stop during database reload");
                const auto path = change == 2 ? std::wstring(database.path) + L"\\missing.db" : std::wstring(database.path);
                Check(reload(path) == (change != 2), "source-policy reload returned the wrong status");
                if (inactive) {
                    const auto deferred = policyFor(first.appPath);
                    Check(deferred.sources.v4 == addresses.v4 && deferred.sources.v6 == addresses.v6 &&
                          deferred.resets == before.resets,
                          "inactive service changed desktop source policies while reloading its snapshot");
                    store.SetAppInterfacesActive(true);
                }
                const auto cleared = policyFor(first.appPath);
                Check(cleared.sources.v4 == SocksProxy::Addresses{}.v4 &&
                      cleared.sources.v6 == SocksProxy::Addresses{}.v6 && cleared.resets == before.resets + 1 &&
                      cleared.luid == (change == 3 ? TestInterface().luid : 0),
                      "database reload retained disabled source addresses or erased the replacement LUID");
                const auto kept = policyFor(retained.appPath);
                Check(change == 2 ? kept.sources.v4 == SocksProxy::Addresses{}.v4 && kept.sources.v6 == SocksProxy::Addresses{}.v6 :
                      kept.sources.v4 == addresses.v4 && kept.sources.v6 == addresses.v6,
                      "database reload cleared a retained application or left fail-closed sources active");
                Check(WaitForSingleObject(stop, 0) == WAIT_TIMEOUT,
                      "database reload stopped a tunnel instead of only reconciling source policies");
                if (change != 2) {
                    Check(reload(database.path) && policyFor(first.appPath).resets == cleared.resets,
                          "unchanged database reload resent a source reset");
                }
                store.ShutdownSocks();
                CloseHandle(stop);
            }
        }
    }
}

void TestReloadCancelsPendingSource() {
    Hooks hooks;
    hooks.hooks.timeoutMs = 60000;
    signalReady = false;
    launchObserved = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    Check(launchObserved != nullptr, "cannot observe proxy startup during database reload");
    RuleDbStorageTests::Database database;
    std::wstring error;
    std::atomic<unsigned> sources{0}, resets{0};
    auto setting = Setting();
    setting.enabled = true;
    {
        RuleStore store;
        Check(store.AttachDatabase(database.path, error), "cannot attach pending-source fixture");
        store.SetAppInterfaceHandler([&](const auto&, uint64_t) { ++resets; return true; }, [] { return true; });
        store.SetAppSourceHandler([&](const auto&, const auto&) { ++sources; return ERROR_SUCCESS; });
        SocksProxy::Addresses addresses;
        addresses.v4 = {10, 2, 3, 4};
        Check(store.SetSocksProxy(setting, &addresses, error), "cannot seed source policy before pending startup");
        store.SetAppInterfacesActive(true);
        Check(WaitForSingleObject(launchObserved, 5000) == WAIT_OBJECT_0,
              "proxy worker did not enter the old readiness wait");
        HANDLE completed = OpenEventW(EVENT_MODIFY_STATE, FALSE, EventName(setting).c_str());
        Check(completed != nullptr, "cannot retain the old generation's Completed event");
        setting.enabled = false;
        {
            RuleDb writer;
            Check(writer.Open(database.path, error) && writer.SaveAll({}, error, {}, {}, {setting}),
                  "cannot disable proxy in the pending-source database");
        }
        Check(store.LoadOnce(database.path, error), "cannot reload disabled proxy during pending startup");
        // Даже одновременная готовность старого туннеля не разрешает прежнему
        // поколению повторно применить уже снятые source-адреса.
        Check(SetEvent(completed) != FALSE, "cannot publish readiness for the obsolete generation");
        store.ShutdownSocks();
        Check(sources == 1 && resets == 2, "obsolete proxy worker restored a source policy after database reload");
        CloseHandle(completed);
    }
    CloseHandle(launchObserved);
    launchObserved = nullptr;
}

void TestMigration() {
    for (unsigned legacy = 0; legacy < 3; ++legacy) {
        RuleDbStorageTests::Database database;
        std::wstring error;
        Rule rule;
        rule.id = 10;
        rule.appPath = LR"(C:\SocksProxyTests\preserved.exe)";
        rule.name = L"preserved rule";
        rule.autoName = false;
        auto setting = Setting();
        setting.username = L"имя";
        setting.password = L"пароль";
        setting.ipv6 = true;
        setting.enabled = legacy == 2;
        {
            RuleDb seed;
            Check(seed.Open(database.path, error) && seed.SaveAll({rule}, error, {}, {}, {setting}),
                  "cannot prepare legacy database");
        }
        if (!legacy) database.Exec("DROP TABLE app_socks;");
        else {
            database.Exec("ALTER TABLE app_socks DROP COLUMN block_other_interfaces;");
            RuleDb reader;
            std::vector<AppSocksSetting> settings;
            Check(reader.OpenReadOnly(database.path, error) && reader.LoadAppSocks(settings, error) &&
                  settings.size() == 1 && settings.front() == setting,
                  "read-only legacy SOCKS settings did not default to blocking other interfaces");
        }
        RuleStore store;
        Check(store.LoadOnce(database.path, error) && store.Count() == 1,
              "adding SOCKS schema removed existing rules");
        Rule loaded;
        Check(store.Get(rule.id, loaded) && loaded.appPath == rule.appPath && loaded.name == rule.name &&
              database.Scalar("SELECT COUNT(*) FROM app_socks;") == (legacy ? 1 : 0) &&
              (!legacy || (store.GetSocksProxy(setting.appPath) == setting &&
                           database.Scalar("SELECT block_other_interfaces FROM app_socks;") == 1)),
              "legacy migration changed preserved rules or SOCKS settings");
        Check(store.GetSocksProxy(L"new application.exe").blockOtherInterfaces,
              "new SOCKS settings did not default to blocking other interfaces");
    }
}

void TestServiceRuntime() {
    Hooks hooks;
    RuleDbStorageTests::Database database;
    auto setting = Setting();
    setting.enabled = true;
    setting.ipv6 = true;
    std::wstring error;
    {
        RuleDb db;
        Check(db.Open(database.path, error) && db.SaveAll({}, error, {}, {}, {setting}), "cannot seed enabled proxy");
    }
    HANDLE applied = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    std::atomic<unsigned> calls{0};
    {
        RuleStore service;
        Check(service.LoadOnce(database.path, error), "cannot load service proxy fixture");
        service.SetAppInterfaceHandler([](const auto&, uint64_t luid) { return luid == 0; }, [] { return true; });
        service.SetAppSourceHandler([&](const auto& path, const auto& addresses) {
            Check(path == setting.appPath && addresses.v4[0] == 10 && addresses.v6[0] == 0xfd,
                  "service applied incorrect source addresses");
            ++calls;
            SetEvent(applied);
            return ERROR_SUCCESS;
        });
        Check(calls == 0, "inactive service applied its snapshot over desktop");
        service.SetAppInterfacesActive(true);
        Check(WaitForSingleObject(applied, 5000) == WAIT_OBJECT_0 && calls == 1 && launches == 1,
              "headless service did not launch and configure the saved SOCKS proxy");
        for (unsigned pass = 2; pass <= 32; ++pass) {
            service.SetAppInterfacesActive(false);
            service.SetAppInterfacesActive(true);
            Check(WaitForSingleObject(applied, 5000) == WAIT_OBJECT_0 && calls == pass,
                  "service did not restore sources exactly once after driver ownership changed");
        }
        const auto readsBeforeToggle = reads;
        for (bool block : {false, true}) {
            setting.blockOtherInterfaces = block;
            Check(service.SetSocksProxy(setting, nullptr, error) &&
                  WaitForSingleObject(applied, 50) == WAIT_TIMEOUT && calls == 32 && reads == readsBeforeToggle,
                  "changing the block flag woke the SOCKS worker or reapplied sources");
        }
        service.SetAppInterfacesActive(false);
    }
    CloseHandle(applied);
}

std::atomic<bool> shutdownServiceActive{false};
bool ShutdownServiceActive() { return shutdownServiceActive.load(); }

struct ShutdownFixture {
    RuleDbStorageTests::Database database;
    std::wstring base = L"Global\\FirewallX.SocksExit.Tests." + std::to_wstring(GetCurrentProcessId()) +
                        L"." + std::to_wstring(++sequence);
    std::wstring desktopName = base + L".Desktop", mutexName = base + L".Mutex";
    SocksProxy::ShutdownHooks hooks{database.path, desktopName.c_str(), mutexName.c_str(), ShutdownServiceActive};
    std::array<HANDLE, 4> stops{};
    HANDLE completed = nullptr;
    std::vector<AppSocksSetting> settings;

    ShutdownFixture() {
        for (size_t i = 0; i < stops.size(); ++i) {
            auto setting = Setting();
            setting.appPath += std::to_wstring(i);
            setting.username = L"shutdown-user";
            setting.password = L"shutdown-password-" + std::to_wstring(i);
            if (i && i < 3) setting.endpoint = settings.front().endpoint;
            if (i == 1) {
                setting.password = settings.front().password;
                setting.ipv6 = true;
            }
            setting.enabled = i < 2;
            stops[i] = CreateEventW(nullptr, TRUE, FALSE, EventName(setting, true).c_str());
            Check(stops[i] != nullptr, "cannot create shutdown Stop fixture");
            if (!i) completed = CreateEventW(nullptr, TRUE, FALSE, EventName(setting).c_str());
            if (i < 3) settings.push_back(std::move(setting));
        }
        Check(completed != nullptr, "cannot create shutdown Completed fixture");
        RuleDb writer;
        std::wstring error;
        Check(writer.Open(database.path, error) && writer.SaveAll({}, error, {}, {}, settings),
              "cannot save shutdown proxy settings");
        shutdownServiceActive = false;
        SocksProxy::SetShutdownHooks(&hooks);
    }
    ~ShutdownFixture() {
        SocksProxy::SetShutdownHooks(nullptr);
        for (HANDLE event : stops) if (event) CloseHandle(event);
        if (completed) CloseHandle(completed);
    }
    void Expect(std::array<bool, 4> signaled) {
        for (size_t i = 0; i < stops.size(); ++i)
            Check(WaitForSingleObject(stops[i], 0) == (signaled[i] ? WAIT_OBJECT_0 : WAIT_TIMEOUT),
                  "shutdown signaled the wrong enabled, disabled or unlisted proxy");
        Check(WaitForSingleObject(completed, 0) == WAIT_TIMEOUT, "shutdown signaled Completed instead of Stop");
    }
};

void TestShutdownPolicy() {
    {
        ShutdownFixture fixture;
        const auto before = fixture.database.Bytes();
        { SocksProxy::ProcessLifetime service(SocksProxy::Owner::Service); }
        fixture.Expect({true, true, false, false});
        Check(fixture.database.Bytes() == before, "service shutdown modified the database");
    }
    {
        ShutdownFixture fixture;
        shutdownServiceActive = true;
        {
            // У оконной копии вообще нет pipe: одного присутствия достаточно.
            SocksProxy::ProcessLifetime desktop(SocksProxy::Owner::Desktop);
            { SocksProxy::ProcessLifetime service(SocksProxy::Owner::Service); }
            fixture.Expect({false, false, false, false});
        }
        fixture.Expect({false, false, false, false});
        Check(!OpenEventW(SYNCHRONIZE, FALSE, fixture.desktopName.c_str()), "desktop presence handle leaked");
    }
    {
        ShutdownFixture fixture;
        { SocksProxy::ProcessLifetime desktop(SocksProxy::Owner::Desktop); }
        fixture.Expect({true, true, false, false});
    }
    {
        ShutdownFixture fixture;
        {
            SocksProxy::ProcessLifetime service(SocksProxy::Owner::Service);
            RuleStore staleSnapshot;
            std::wstring error;
            Check(staleSnapshot.LoadOnce(fixture.database.path, error), "cannot load stale service snapshot");
            fixture.database.Exec("UPDATE app_socks SET enabled=1-enabled;");
        }
        fixture.Expect({false, false, true, false});
    }
    {
        ShutdownFixture fixture;
        fixture.database.Exec("DROP TABLE app_socks;");
        const auto before = fixture.database.Bytes();
        { SocksProxy::ProcessLifetime service(SocksProxy::Owner::Service); }
        fixture.Expect({false, false, false, false});
        Check(fixture.database.Bytes() == before, "shutdown migrated a legacy database");
        Check(fixture.database.Scalar("SELECT COUNT(*) FROM sqlite_master WHERE name='app_socks';") == 0,
              "shutdown recreated a missing SOCKS table");
    }
    {
        ShutdownFixture fixture;
        const std::wstring missing = std::wstring(fixture.database.path) + L".missing";
        fixture.hooks.databasePath = missing.c_str();
        { SocksProxy::ProcessLifetime desktop(SocksProxy::Owner::Desktop); }
        fixture.Expect({false, false, false, false});
        Check(GetFileAttributesW(missing.c_str()) == INVALID_FILE_ATTRIBUTES,
              "shutdown created a missing database");
    }
}

void TestRuntimeShutdown() {
    Hooks hooks;
    hooks.hooks.timeoutMs = 60000;
    signalReady = false;
    launchObserved = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    Check(launchObserved != nullptr, "cannot observe pending SOCKS startup");
    std::atomic<unsigned> sources{0};
    {
        SocksProxy::Runtime runtime;
        runtime.Configure([](const auto&, uint64_t) { return true; },
            [&](const auto&, const auto&) { ++sources; return ERROR_SUCCESS; }, [] { return true; });
        auto setting = Setting();
        setting.enabled = true;
        runtime.Sync({setting}, true);
        Check(WaitForSingleObject(launchObserved, 5000) == WAIT_OBJECT_0,
              "SOCKS worker did not enter the readiness wait");
        const ULONGLONG started = GetTickCount64();
        runtime.Shutdown();
        runtime.Shutdown();
        Check(GetTickCount64() - started < 2000 && sources == 0,
              "SOCKS shutdown did not cancel pending startup before returning");
        setting.endpoint = L"must-not-restart.example:1080";
        runtime.Sync({setting}, true);
        Check(WaitForSingleObject(launchObserved, 20) == WAIT_TIMEOUT && launches == 1,
              "SOCKS worker restarted after final shutdown");
    }
    CloseHandle(launchObserved);
    launchObserved = nullptr;
}

void TestSimultaneousShutdown() {
    ShutdownFixture fixture;
    for (unsigned pass = 0; pass < 16; ++pass) {
        for (HANDLE event : fixture.stops) ResetEvent(event);
        shutdownServiceActive = true;
        auto desktop = std::make_unique<SocksProxy::ProcessLifetime>(SocksProxy::Owner::Desktop);
        auto service = std::make_unique<SocksProxy::ProcessLifetime>(SocksProxy::Owner::Service);
        HANDLE start = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Check(start != nullptr, "cannot synchronize simultaneous shutdown");
        // STOP_PENDING опубликован до освобождения транспортов и runtime службы.
        shutdownServiceActive = false;
        std::thread a([&] { WaitForSingleObject(start, INFINITE); desktop.reset(); });
        std::thread b([&] { WaitForSingleObject(start, INFINITE); service.reset(); });
        SetEvent(start);
        a.join();
        b.join();
        CloseHandle(start);
        fixture.Expect({true, true, false, false});
    }
}

void TestDisconnectedDesktopProcess() {
    ShutdownFixture fixture;
    const std::wstring readyName = fixture.base + L".Ready", finishName = fixture.base + L".Finish";
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, readyName.c_str());
    HANDLE finish = CreateEventW(nullptr, TRUE, FALSE, finishName.c_str());
    Check(ready && finish, "cannot create disconnected desktop fixture events");
    wchar_t executable[32768]{};
    Check(GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable))) != 0,
          "cannot locate shutdown test executable");
    std::wstring command = SocksProxy::QuoteArgument(executable) + L" --socks-desktop-holder";
    for (const wchar_t* argument : {static_cast<const wchar_t*>(fixture.database.path),
                                   fixture.desktopName.c_str(), fixture.mutexName.c_str(),
                                   readyName.c_str(), finishName.c_str()})
        command += L" " + SocksProxy::QuoteArgument(argument);
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    Check(CreateProcessW(executable, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                         nullptr, nullptr, &startup, &child) != FALSE, "cannot launch disconnected desktop fixture");
    CloseHandle(child.hThread);
    const bool alive = WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0;
    if (alive) {
        { SocksProxy::ProcessLifetime service(SocksProxy::Owner::Service); }
        fixture.Expect({false, false, false, false});
    }
    SetEvent(finish);
    const DWORD ended = WaitForSingleObject(child.hProcess, 5000);
    DWORD exitCode = 1;
    GetExitCodeProcess(child.hProcess, &exitCode);
    CloseHandle(child.hProcess);
    CloseHandle(finish);
    CloseHandle(ready);
    Check(alive && ended == WAIT_OBJECT_0 && exitCode == 0, "disconnected desktop fixture failed");
    { SocksProxy::ProcessLifetime service(SocksProxy::Owner::Service); }
    fixture.Expect({true, true, false, false});
}
} // namespace

int RunShutdownChild() {
    int count = 0;
    wchar_t** arguments = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!arguments || count != 7) { if (arguments) LocalFree(arguments); return 1; }
    SocksProxy::ShutdownHooks hooks{arguments[2], arguments[3], arguments[4], [] { return true; }};
    SocksProxy::SetShutdownHooks(&hooks);
    int result = 1;
    {
        SocksProxy::ProcessLifetime desktop(SocksProxy::Owner::Desktop);
        HANDLE marker = OpenEventW(SYNCHRONIZE, FALSE, arguments[3]);
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, arguments[5]);
        HANDLE finish = OpenEventW(SYNCHRONIZE, FALSE, arguments[6]);
        if (marker && ready && finish && SetEvent(ready) && WaitForSingleObject(finish, 5000) == WAIT_OBJECT_0)
            result = 0;
        if (marker) CloseHandle(marker);
        if (ready) CloseHandle(ready);
        if (finish) CloseHandle(finish);
    }
    SocksProxy::SetShutdownHooks(nullptr);
    LocalFree(arguments);
    return result;
}

void Run() {
    TestNamesAndArguments();
    TestCredentialNames();
    TestReadiness();
    TestEndpointLengthIsolation();
    TestReadinessTimeout();
    TestCaseInsensitiveTunnel();
    TestCredentialIsolation();
    TestIpv6Isolation();
    TestSharedTunnelLifetime();
    TestStorageAndPolicies();
    TestEditorRollbackStorage();
    TestReloadSourcePolicies();
    TestReloadCancelsPendingSource();
    TestMigration();
    TestServiceRuntime();
    TestShutdownPolicy();
    TestRuntimeShutdown();
    TestSimultaneousShutdown();
    TestDisconnectedDesktopProcess();
}
} // namespace SocksProxyTests
