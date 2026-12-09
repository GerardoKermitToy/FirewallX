#pragma once
#include "ServiceControl.h"
#include "AppInfo.h"
#include "Ingest.h"
#include "FlowStore.h"
#include "ProcessProtectionOptions.h"
#include <shellapi.h>

// Настоящий ServiceMain с подменой SCM и транспорта: драйверы и служба Windows
// не запускаются, но порядок очистки проверяется непосредственно при STOPPED.
namespace ServiceShutdownTests {
struct Probe {
    SocksProxyTests::ShutdownFixture fixture;
    DWORD protectionError = ERROR_SUCCESS, expectedError = ERROR_SUCCESS;
    DWORD control = SERVICE_CONTROL_STOP;
    bool eventFailure = false, driverFailure = false, preserve = false;
    bool started = false, stopped = false, attached = false, detached = false;
    LPHANDLER_FUNCTION_EX handler = nullptr;
    LPVOID context = nullptr;
    std::vector<DWORD> states;
    static inline Probe* active = nullptr;
};

SERVICE_STATUS_HANDLE WINAPI Register(LPCWSTR, LPHANDLER_FUNCTION_EX handler, LPVOID context) {
    Probe::active->handler = handler;
    Probe::active->context = context;
    return reinterpret_cast<SERVICE_STATUS_HANDLE>(1);
}

BOOL WINAPI Report(SERVICE_STATUS_HANDLE, LPSERVICE_STATUS status) {
    auto& probe = *Probe::active;
    const DWORD state = status->dwCurrentState;
    probe.states.push_back(state);
    if (state == SERVICE_RUNNING)
        probe.handler(probe.control, 0, nullptr, probe.context);
    if (state == SERVICE_STOPPED) {
        Check(status->dwWin32ExitCode == probe.expectedError, "service shutdown lost its exit code");
        Check(!probe.started || (probe.stopped && probe.detached),
              "service reported STOPPED before stopping transport and detaching rules");
        probe.fixture.Expect(probe.preserve ? std::array<bool, 4>{false, false, false, false}
                                          : std::array<bool, 4>{true, true, false, false});
    }
    return TRUE;
}

HANDLE WINAPI CreateStopEvent(LPSECURITY_ATTRIBUTES security, BOOL manual, BOOL initial, LPCWSTR name) {
    if (Probe::active->eventFailure) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return CreateEventW(security, manual, initial, name);
}

std::wstring DatabasePath(const wchar_t*) { return Probe::active->fixture.database.path; }
bool DebugPrivilege() { return true; }
void Start() { Probe::active->started = true; }
void Stop() { Probe::active->stopped = true; }
bool Ready(DWORD) { return !Probe::active->driverFailure; }
DWORD LastError() { return ERROR_ACCESS_DENIED; }

namespace Protection {
DWORD ApplySaved() { return Probe::active->protectionError; }
}
namespace Policy {
FirewallPolicy Load() { return FirewallPolicy::Learning; }
}
namespace Services {
void Invalidate() {}
uint64_t Version(bool) { return 0; }
void SetMonitoring(bool) {}
void Shutdown() {}
}
namespace Addresses {
uint64_t Version(bool) { return 0; }
void Shutdown() {}
}
struct Ingest {
    static Ingest& Instance() { static Ingest value; return value; }
    void Attach(RuleStore*, void*, IngestMode, FirewallPolicy) { Probe::active->attached = true; }
    void Detach() { Probe::active->detached = true; }
};
struct FlowStore {
    static FlowStore& Instance() { static FlowStore value; return value; }
    void Enable(bool) {}
};
} // namespace ServiceShutdownTests

#define RegisterServiceCtrlHandlerExW ServiceShutdownTests::Register
#define SetServiceStatus ServiceShutdownTests::Report
#define CreateEventW ServiceShutdownTests::CreateStopEvent
#define ModuleDirFile ServiceShutdownTests::DatabasePath
#define EnableDebugPrivilege ServiceShutdownTests::DebugPrivilege
#define portmaster_start ServiceShutdownTests::Start
#define portmaster_stop ServiceShutdownTests::Stop
#define portmaster_wait_ready ServiceShutdownTests::Ready
#define portmaster_last_error ServiceShutdownTests::LastError
#define ProcessProtectionOptions ServiceShutdownTests::Protection
#define FirewallPolicySetting ServiceShutdownTests::Policy
#define ServiceInfo ServiceShutdownTests::Services
#define AddrMacros ServiceShutdownTests::Addresses
#define Ingest ServiceShutdownTests::Ingest
#define FlowStore ServiceShutdownTests::FlowStore
#include "../ServiceControl.cpp"
#undef FlowStore
#undef Ingest
#undef AddrMacros
#undef ServiceInfo
#undef FirewallPolicySetting
#undef ProcessProtectionOptions
#undef portmaster_last_error
#undef portmaster_wait_ready
#undef portmaster_stop
#undef portmaster_start
#undef EnableDebugPrivilege
#undef ModuleDirFile
#undef CreateEventW
#undef SetServiceStatus
#undef RegisterServiceCtrlHandlerExW

namespace ServiceShutdownTests {
void Run() {
    for (DWORD control : {SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN}) {
        for (bool preserve : {false, true}) {
            for (unsigned failure = 0; failure != 4; ++failure) {
                if (control == SERVICE_CONTROL_SHUTDOWN && failure) continue;
                Probe probe;
                probe.control = control;
                probe.preserve = preserve || control == SERVICE_CONTROL_SHUTDOWN;
                probe.protectionError = failure == 1 ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
                probe.eventFailure = failure == 2;
                probe.driverFailure = failure == 3;
                probe.expectedError = failure == 2 ? ERROR_NOT_ENOUGH_MEMORY
                    : failure ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
                Probe::active = &probe;
                std::unique_ptr<SocksProxy::ProcessLifetime> desktop;
                if (preserve) {
                    SocksProxyTests::shutdownServiceActive = true;
                    desktop = std::make_unique<SocksProxy::ProcessLifetime>(SocksProxy::Owner::Desktop);
                }
                FirewallX::ServiceMain(0, nullptr);
                Check(!probe.states.empty() && probe.states.front() == SERVICE_START_PENDING &&
                      probe.states.back() == SERVICE_STOPPED &&
                      std::count(probe.states.begin(), probe.states.end(), SERVICE_STOPPED) == 1,
                      "service reported an invalid shutdown status sequence");
                Check(probe.started == (failure == 0 || failure == 3) && probe.attached == probe.started,
                      "service started transport after an initialization failure");
                desktop.reset();
                Probe::active = nullptr;
            }
        }
    }
}
} // namespace ServiceShutdownTests
