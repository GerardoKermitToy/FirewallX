#include "SocksProxy.h"
#include "ServiceControl.h"
#include "AppInfo.h"
#include "RuleDb.h"
#include <sddl.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <algorithm>
#include <cwchar>

namespace SocksProxy {
namespace {
constexpr wchar_t kPasswordVariable[] = L"FIREWALLX_SOCKS_PASSWORD";

class Handle {
public:
    explicit Handle(HANDLE value = nullptr) : value_(value) {}
    ~Handle() { if (value_) CloseHandle(value_); }
    HANDLE get() const { return value_; }
private:
    HANDLE value_;
};

class MutexLock {
public:
    explicit MutexLock(HANDLE mutex) : mutex_(mutex) {
        if (!mutex_) return;
        const DWORD result = WaitForSingleObject(mutex_, INFINITE);
        locked_ = result == WAIT_OBJECT_0 || result == WAIT_ABANDONED;
    }
    ~MutexLock() { if (locked_) ReleaseMutex(mutex_); }
    bool locked() const { return locked_; }
private:
    HANDLE mutex_;
    bool locked_ = false;
};

#ifdef FIREWALLX_TEST_SOCKS
ShutdownHooks* shutdownHooks = nullptr;
#endif

const wchar_t* DesktopEventName() {
#ifdef FIREWALLX_TEST_SOCKS
    if (shutdownHooks) return shutdownHooks->desktopEvent;
#endif
    return AppInfo::kDesktopPresenceEvent;
}

const wchar_t* ShutdownMutexName() {
#ifdef FIREWALLX_TEST_SOCKS
    if (shutdownHooks) return shutdownHooks->mutexName;
#endif
    return AppInfo::kSocksShutdownMutex;
}

bool DesktopPresent() {
    Handle event(OpenEventW(SYNCHRONIZE, FALSE, DesktopEventName()));
    if (event.get()) return true;
    const DWORD error = GetLastError();
    // Отказ в доступе не доказывает отсутствие оконного процесса.
    return error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND;
}

bool ServiceActive() {
#ifdef FIREWALLX_TEST_SOCKS
    if (shutdownHooks) return shutdownHooks->serviceActive();
#endif
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return true;
    SC_HANDLE service = OpenServiceW(manager, AppInfo::kServiceName, SERVICE_QUERY_STATUS);
    const DWORD error = service ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(manager);
    if (!service) return error != ERROR_SERVICE_DOES_NOT_EXIST;
    SERVICE_STATUS_PROCESS status{};
    DWORD needed = 0;
    const BOOL queried = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
        reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed);
    CloseServiceHandle(service);
    // STOP_PENDING уже не может принять управление от закрывающегося desktop.
    return !queried || (status.dwCurrentState != SERVICE_STOPPED &&
                       status.dwCurrentState != SERVICE_STOP_PENDING);
}

void StopSavedProxies() {
#ifdef FIREWALLX_TEST_SOCKS
    const std::wstring path = shutdownHooks ? shutdownHooks->databasePath : ModuleDirFile(AppInfo::kRulesDb);
#else
    const std::wstring path = ModuleDirFile(AppInfo::kRulesDb);
#endif
    RuleDb database;
    std::wstring ignored;
    std::vector<AppSocksSetting> settings;
    // Снимок службы мог устареть: берём актуальные enabled из файла, ничего
    // не создавая и не мигрируя. Ошибка чтения не разрешает трогать другие прокси.
    if (!database.OpenReadOnly(path, ignored) || !database.LoadAppSocks(settings, ignored)) return;
    database.Close();
    for (const auto& setting : settings)
        if (setting.enabled) Stop(setting);
}

bool EndpointParts(const std::wstring& endpoint, std::string& host, unsigned& port) {
    std::wstring_view text(endpoint);
    if (text.starts_with(L"socks5://")) text.remove_prefix(9);
    if (text.empty() || text.find(L'\0') != text.npos ||
        text.find_first_of(L"/@\\?# \r\n\t\"") != text.npos) return false;
    std::wstring_view address, service;
    if (text.front() == L'[') {
        const auto close = text.find(L']');
        if (close == text.npos || close + 1 >= text.size() || text[close + 1] != L':') return false;
        address = text.substr(1, close - 1);
        service = text.substr(close + 2);
        const auto scope = address.find(L'%');
        const std::wstring literal(address.substr(0, scope));
        IN6_ADDR ip{};
        if (InetPtonW(AF_INET6, literal.c_str(), &ip) != 1) return false;
        if (scope != address.npos) {
            const auto zone = address.substr(scope + 1);
            uint64_t index = 0;
            if (zone.empty()) return false;
            for (wchar_t c : zone) {
                if (c < L'0' || c > L'9') return false;
                index = index * 10 + (c - L'0');
                if (index > MAXDWORD) return false;
            }
            if (!index) return false;
        }
    } else {
        const auto colon = text.find(L':');
        if (colon == text.npos || !colon || text.find(L':', colon + 1) != text.npos ||
            text.find_first_of(L"[]%") != text.npos) return false;
        address = text.substr(0, colon);
        service = text.substr(colon + 1);
    }
    port = 0;
    if (service.empty()) return false;
    for (wchar_t c : service) {
        if (c < L'0' || c > L'9') return false;
        port = port * 10 + (c - L'0');
        if (port > 65535) return false;
    }
    if (!port) return false;
    host = WideToUtf8(std::wstring(address));
    // wintun обрезает хост до 100 байт UTF-8: более длинные адреса могут совпасть.
    return !host.empty() && host.size() <= 100;
}

DWORD ReadAddresses(const std::wstring& name, bool ipv6, Addresses& addresses) {
    NET_LUID luid{};
    DWORD error = ConvertInterfaceAliasToLuid(name.c_str(), &luid);
    if (error) return error;
    MIB_UNICASTIPADDRESS_TABLE* table = nullptr;
    error = GetUnicastIpAddressTable(AF_UNSPEC, &table);
    if (error) return error;
    bool found4 = false, found6 = !ipv6;
    Addresses result;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        if (row.InterfaceLuid.Value != luid.Value || row.DadState != IpDadStatePreferred) continue;
        if (row.Address.si_family == AF_INET && !found4) {
            std::memcpy(result.v4.data(), &row.Address.Ipv4.sin_addr, result.v4.size());
            found4 = std::any_of(result.v4.begin(), result.v4.end(), [](auto b) { return b != 0; });
        } else if (ipv6 && row.Address.si_family == AF_INET6 && !found6 &&
                   !IN6_IS_ADDR_LINKLOCAL(&row.Address.Ipv6.sin6_addr)) {
            std::memcpy(result.v6.data(), &row.Address.Ipv6.sin6_addr, result.v6.size());
            found6 = std::any_of(result.v6.begin(), result.v6.end(), [](auto b) { return b != 0; });
        }
    }
    FreeMibTable(table);
    if (!found4 || !found6) return ERROR_ADDRESS_NOT_ASSOCIATED;
    addresses = result;
    return ERROR_SUCCESS;
}

DWORD Launch(const AppSocksSetting& setting, HANDLE& process) {
    const std::wstring executable = ModuleDirFile(L"wintun-socksw.exe");
    std::wstring command = QuoteArgument(executable) + L" " + Arguments(setting);
    // Пароль получает только дочерний процесс, окружение FirewallX не меняется.
    LPWCH inherited = GetEnvironmentStringsW();
    if (!inherited) return GetLastError();
    std::vector<std::wstring> variables;
    const std::wstring prefix = std::wstring(kPasswordVariable) + L"=";
    for (const wchar_t* p = inherited; *p; p += std::wcslen(p) + 1) {
        if (_wcsnicmp(p, prefix.c_str(), prefix.size()) != 0) variables.emplace_back(p);
    }
    FreeEnvironmentStringsW(inherited);
    if (!setting.username.empty()) variables.push_back(prefix + setting.password);
    std::sort(variables.begin(), variables.end(), [](const auto& a, const auto& b) {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    });
    std::vector<wchar_t> environment;
    for (auto& variable : variables) {
        environment.insert(environment.end(), variable.begin(), variable.end());
        environment.push_back(L'\0');
        SecureZeroMemory(variable.data(), variable.size() * sizeof(wchar_t));
    }
    environment.push_back(L'\0');
    if (environment.size() == 1) environment.push_back(L'\0');
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION info{};
    const std::wstring directory = executable.substr(0, executable.find_last_of(L"\\/"));
    const BOOL started = CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, environment.data(), directory.c_str(), &startup, &info);
    const DWORD error = started ? ERROR_SUCCESS : GetLastError();
    SecureZeroMemory(environment.data(), environment.size() * sizeof(wchar_t));
    if (started) {
        CloseHandle(info.hThread);
        process = info.hProcess;
    }
    return error;
}
} // namespace

bool InterfaceName(const AppSocksSetting& setting, std::wstring& name) {
    std::string host;
    unsigned port = 0;
    if (!EndpointParts(setting.endpoint, host, port)) return false;
    name.clear();
    // wintun приводит ASCII адреса к нижнему регистру и заменяет небезопасные байты UTF-8.
    for (unsigned char c : host) {
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        const bool safe = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '-';
        name.push_back(safe ? static_cast<wchar_t>(c) : L'_');
    }
    name += L"_" + std::to_wstring(port);
    if (setting.ipv6 || !setting.username.empty() || !setting.password.empty()) {
        // CRC32/IEEE от UTF-8 логина, NUL, пароля, NUL и байта IPv6 (0/1), как в wintun.
        uint32_t checksum = 0xffffffffu;
        const auto update = [&](std::string_view text) {
            for (unsigned char byte : text) {
                checksum ^= byte;
                for (unsigned bit = 0; bit < 8; ++bit)
                    checksum = (checksum >> 1) ^ (0xedb88320u & (0u - (checksum & 1u)));
            }
        };
        update(WideToUtf8(setting.username));
        update(std::string_view("\0", 1));
        update(WideToUtf8(setting.password));
        update(std::string_view(setting.ipv6 ? "\0\1" : "\0\0", 2));
        checksum = ~checksum;
        name.push_back(L'_');
        for (int shift = 28; shift >= 0; shift -= 4)
            name.push_back(L"0123456789ABCDEF"[(checksum >> shift) & 0xfu]);
    }
    return true;
}

bool Valid(const AppSocksSetting& setting) {
    std::wstring name;
    return setting.username.empty() == setting.password.empty() &&
        setting.username.find(L'\0') == std::wstring::npos &&
        setting.password.find(L'\0') == std::wstring::npos &&
        InterfaceName(setting, name) &&
        WideToUtf8(setting.username).size() <= 255 && WideToUtf8(setting.password).size() <= 255;
}

std::wstring QuoteArgument(const std::wstring& value) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t c : value) {
        if (c == L'\\') { ++slashes; continue; }
        result.append(slashes * (c == L'\"' ? 2 : 1), L'\\');
        if (c == L'\"') result.push_back(L'\\');
        result.push_back(c);
        slashes = 0;
    }
    result.append(slashes * 2, L'\\');
    return result + L'\"';
}

std::wstring Arguments(const AppSocksSetting& setting) {
    std::wstring command = L"--proxy " + QuoteArgument(setting.endpoint);
    if (setting.ipv6) command += L" --ipv6";
    if (!setting.username.empty())
        command += L" --username " + QuoteArgument(setting.username) + L" --password-env " + kPasswordVariable;
    return command;
}

void Stop(const AppSocksSetting& setting) {
    std::wstring name;
    if (!InterfaceName(setting, name)) return;
    name = L"Global\\WintunSocks.Stop." + name;
    Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, name.c_str()));
    if (event.get()) SetEvent(event.get());
}

ProcessLifetime::ProcessLifetime(Owner owner) : owner_(owner) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) return;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    mutex_ = CreateMutexExW(&security, ShutdownMutexName(), 0, SYNCHRONIZE | MUTEX_MODIFY_STATE);
    if (owner_ == Owner::Desktop) {
        MutexLock lock(mutex_);
        if (lock.locked())
            desktop_ = CreateEventExW(&security, DesktopEventName(), CREATE_EVENT_MANUAL_RESET, SYNCHRONIZE);
    }
    LocalFree(descriptor);
}

ProcessLifetime::~ProcessLifetime() { Finish(); }

void ProcessLifetime::Finish() {
    {
        // При завершении Windows не ждём очистку другой копии и не отправляем Stop.
        MutexLock lock(stopProxies_.load() ? mutex_ : nullptr);
        if (desktop_) { CloseHandle(desktop_); desktop_ = nullptr; }
        // Закрытие маркера и решение об остановке сериализованы со службой:
        // при одновременном выходе обе копии не оставят прокси друг другу.
        if (lock.locked()) {
            try {
                if (owner_ == Owner::Service ? !DesktopPresent() : !ServiceActive()) StopSavedProxies();
            } catch (...) {
                // Завершение программы не должно выводить окна или бросать исключения.
            }
        }
    }
    if (mutex_) { CloseHandle(mutex_); mutex_ = nullptr; }
}

#ifdef FIREWALLX_TEST_SOCKS
PrepareHooks* prepareHooks = nullptr;
void SetPrepareHooks(PrepareHooks* hooks) { prepareHooks = hooks; }
void SetShutdownHooks(ShutdownHooks* hooks) { shutdownHooks = hooks; }
#endif

DWORD Prepare(const AppSocksSetting& setting, HANDLE cancel, Addresses& addresses) {
    if (!Valid(setting)) return ERROR_INVALID_PARAMETER;
    if (cancel && WaitForSingleObject(cancel, 0) == WAIT_OBJECT_0) return ERROR_CANCELLED;
    std::wstring name;
    InterfaceName(setting, name);
    const std::wstring completed = L"Global\\WintunSocks.Completed." + name;
    // Completed никогда не сигнализируем и не сбрасываем: им владеет wintun.
    Handle event(CreateEventExW(nullptr, completed.c_str(), CREATE_EVENT_MANUAL_RESET, SYNCHRONIZE));
    if (!event.get()) return GetLastError();
    const bool existed = GetLastError() == ERROR_ALREADY_EXISTS;
    HANDLE child = nullptr;
    if (!existed) {
        const DWORD error =
#ifdef FIREWALLX_TEST_SOCKS
            prepareHooks ? prepareHooks->launch(setting, child) :
#endif
            Launch(setting, child);
        if (error) return error;
    }
    Handle process(child);
    HANDLE waits[3]{event.get()};
    DWORD count = 1;
    const DWORD cancelIndex = cancel ? count : MAXDWORD;
    if (cancel) waits[count++] = cancel;
    const DWORD processIndex = child ? count : MAXDWORD;
    if (child) waits[count++] = child;
    // При запуске службы сеть и туннель могут готовиться дольше, чем на рабочем столе.
    const DWORD timeoutMs = FirewallX::IsService() ? 120000 : 60000;
    const DWORD result =
#ifdef FIREWALLX_TEST_SOCKS
        prepareHooks && prepareHooks->waitForReady ? prepareHooks->waitForReady(count, waits, timeoutMs) :
#endif
        WaitForMultipleObjects(count, waits, FALSE,
#ifdef FIREWALLX_TEST_SOCKS
        prepareHooks ? prepareHooks->timeoutMs :
#endif
        timeoutMs);
    if (result == WAIT_OBJECT_0) {
        const DWORD error =
#ifdef FIREWALLX_TEST_SOCKS
            prepareHooks ? prepareHooks->readAddresses(name, setting.ipv6, addresses) :
#endif
            ReadAddresses(name, setting.ipv6, addresses);
        if (error && child) Stop(setting);
        return error;
    }
    if (result == WAIT_FAILED) return GetLastError();
    if (result == WAIT_OBJECT_0 + cancelIndex) return ERROR_CANCELLED;
    if (result == WAIT_OBJECT_0 + processIndex) return ERROR_PROCESS_ABORTED;
    // Запущенный нами процесс не должен остаться после неудавшегося включения.
    if (child) Stop(setting);
    return ERROR_TIMEOUT;
}

Runtime::~Runtime() { Shutdown(); }

void Runtime::Shutdown() {
    {
        std::lock_guard lock(mutex_);
        if (stopping_) return;
        stopping_ = true;
        if (cancel_) SetEvent(cancel_);
        if (wake_) SetEvent(wake_);
    }
    if (thread_) { WaitForSingleObject(thread_, INFINITE); CloseHandle(thread_); }
    if (cancel_) CloseHandle(cancel_);
    if (wake_) CloseHandle(wake_);
}

void Runtime::Configure(InterfaceHandler interfaceHandler, SourceHandler sourceHandler,
                        std::function<bool()> enableRoutes) {
    std::lock_guard lock(mutex_);
    interfaceHandler_ = std::move(interfaceHandler);
    sourceHandler_ = std::move(sourceHandler);
    enableRoutes_ = std::move(enableRoutes);
}

void Runtime::Sync(const std::vector<AppSocksSetting>& settings, bool active) {
    std::lock_guard lock(mutex_);
    if (stopping_) return;
    if (active_ == active && std::equal(settings_.begin(), settings_.end(), settings.begin(), settings.end(),
        [](const auto& a, const auto& b) { return a.SameProxy(b); })) return;
    settings_ = settings;
    active_ = active;
    ++generation_;
    if (!thread_ && active && sourceHandler_ &&
        std::any_of(settings.begin(), settings.end(), [](const auto& s) { return s.enabled; })) {
        if (!wake_) wake_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!cancel_) cancel_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (wake_ && cancel_) thread_ = CreateThread(nullptr, 0, ThreadEntry, this, 0, nullptr);
    }
    if (cancel_) SetEvent(cancel_);
    if (wake_) SetEvent(wake_);
}

DWORD Runtime::Apply(const std::wstring& path, const Addresses& addresses, uint64_t previousLuid) {
    std::lock_guard lock(mutex_);
    if (!sourceHandler_ || !interfaceHandler_) return ERROR_NOT_READY;
    if (enableRoutes_ && !enableRoutes_()) return ERROR_NOT_SUPPORTED;
    if (!interfaceHandler_(path, 0)) return ERROR_WRITE_FAULT;
    const DWORD error = sourceHandler_(path, addresses);
    if (error) {
        sourceHandler_(path, {});
        interfaceHandler_(path, previousLuid);
    }
    return error;
}

void Runtime::Clear(const std::wstring& path) {
    std::lock_guard lock(mutex_);
    if (sourceHandler_) sourceHandler_(path, {});
}

void Runtime::Restore(const std::wstring& path, uint64_t luid) {
    std::lock_guard lock(mutex_);
    if (sourceHandler_) sourceHandler_(path, {});
    if (interfaceHandler_) interfaceHandler_(path, luid);
}

DWORD WINAPI Runtime::ThreadEntry(void* self) {
    static_cast<Runtime*>(self)->Run();
    return 0;
}

void Runtime::Run() {
    uint64_t processedGeneration = 0;
    for (;;) {
        WaitForSingleObject(wake_, INFINITE);
        std::vector<AppSocksSetting> settings;
        uint64_t generation;
        {
            std::lock_guard lock(mutex_);
            if (stopping_) return;
            // Старое пробуждение может прочитать уже новое поколение; его
            // собственный сигнал останется в wake_, но повторная работа не нужна.
            if (!active_ || generation_ == processedGeneration) continue;
            processedGeneration = generation = generation_;
            settings = settings_;
            ResetEvent(cancel_);
        }
        for (const auto& setting : settings) {
            if (!setting.enabled) continue;
            {
                std::lock_guard lock(mutex_);
                if (stopping_ || !active_ || generation != generation_) break;
            }
            Addresses addresses;
            if (Prepare(setting, cancel_, addresses) != ERROR_SUCCESS) continue;
            // Проверка поколения и применение атомарны относительно смены владельца.
            std::lock_guard lock(mutex_);
            if (stopping_ || !active_ || generation != generation_) break;
            if (!sourceHandler_ || !interfaceHandler_ || (enableRoutes_ && !enableRoutes_())) continue;
            if (!interfaceHandler_(setting.appPath, 0)) continue;
            if (sourceHandler_(setting.appPath, addresses) != ERROR_SUCCESS)
                sourceHandler_(setting.appPath, {});
        }
    }
}
} // namespace SocksProxy
