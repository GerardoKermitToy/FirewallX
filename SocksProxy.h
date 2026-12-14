#pragma once
#include "Common.h"
#include <array>
#include <atomic>
#include <functional>
#include <mutex>

struct AppSocksSetting {
    std::wstring appPath;
    std::wstring endpoint;
    std::wstring username;
    std::wstring password;
    bool ipv6 = false;
    bool enabled = false;
    bool blockOtherInterfaces = true;
    // Смена блокировки не меняет туннель и не требует повторного применения source.
    bool SameProxy(const AppSocksSetting& other) const {
        return appPath == other.appPath && endpoint == other.endpoint &&
            username == other.username && password == other.password &&
            ipv6 == other.ipv6 && enabled == other.enabled;
    }
    bool operator==(const AppSocksSetting&) const = default;
};

namespace SocksProxy {
struct Addresses {
    std::array<uint8_t, 4> v4{};
    std::array<uint8_t, 16> v6{};
};

// Имя и аргументы должны точно соответствовать парсеру wintun-socksw.
bool InterfaceName(const AppSocksSetting& setting, std::wstring& name);
bool Valid(const AppSocksSetting& setting);
std::wstring QuoteArgument(const std::wstring& value);
std::wstring Arguments(const AppSocksSetting& setting);
DWORD Prepare(const AppSocksSetting& setting, HANDLE cancel, Addresses& addresses);
void Stop(const AppSocksSetting& setting);

// Маркер desktop живёт независимо от подключения к службе. Последний владелец
// останавливает только включённые в БД прокси после завершения рабочих потоков,
// кроме завершения Windows: тогда wintun-socksw останавливается самостоятельно.
enum class Owner { Desktop, Service };
class ProcessLifetime {
public:
    explicit ProcessLifetime(Owner owner);
    ~ProcessLifetime();
    void PreserveProxies() { stopProxies_.store(false); }
    void Finish();
    ProcessLifetime(const ProcessLifetime&) = delete;
    ProcessLifetime& operator=(const ProcessLifetime&) = delete;
private:
    Owner owner_;
    std::atomic<bool> stopProxies_{true};
    HANDLE mutex_ = nullptr, desktop_ = nullptr;
};

#ifdef FIREWALLX_TEST_SOCKS
struct ShutdownHooks {
    const wchar_t* databasePath;
    const wchar_t* desktopEvent;
    const wchar_t* mutexName;
    bool (*serviceActive)();
};
void SetShutdownHooks(ShutdownHooks* hooks);
struct PrepareHooks {
    DWORD (*launch)(const AppSocksSetting&, HANDLE&);
    DWORD (*readAddresses)(const std::wstring&, bool, Addresses&);
    DWORD timeoutMs = 60000;
    DWORD (*waitForReady)(DWORD, const HANDLE*, DWORD) = nullptr;
};
void SetPrepareHooks(PrepareHooks* hooks);
#endif

// Рабочий поток просыпается только при смене настроек/драйверной сессии.
// При передаче управления desktop он отменяет ожидание, но не останавливает туннели.
class Runtime {
public:
    using InterfaceHandler = std::function<bool(const std::wstring&, uint64_t)>;
    using SourceHandler = std::function<DWORD(const std::wstring&, const Addresses&)>;
    ~Runtime();
    void Shutdown();
    void Configure(InterfaceHandler interfaceHandler, SourceHandler sourceHandler,
                   std::function<bool()> enableRoutes);
    void Sync(const std::vector<AppSocksSetting>& settings, bool active);
    DWORD Apply(const std::wstring& path, const Addresses& addresses, uint64_t previousLuid = 0);
    void Clear(const std::wstring& path);
    void Restore(const std::wstring& path, uint64_t luid);
private:
    static DWORD WINAPI ThreadEntry(void* self);
    void Run();
    std::mutex mutex_;
    InterfaceHandler interfaceHandler_;
    SourceHandler sourceHandler_;
    std::function<bool()> enableRoutes_;
    std::vector<AppSocksSetting> settings_;
    HANDLE wake_ = nullptr, cancel_ = nullptr, thread_ = nullptr;
    uint64_t generation_ = 0;
    bool active_ = false, stopping_ = false;
};
} // namespace SocksProxy
