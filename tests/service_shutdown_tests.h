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
    bool eventFailure = false, serviceEventFailure = false, driverFailure = false, preserve = false;
    bool notifyServices = false;
    unsigned eventCalls = 0, serviceFlushes = 0;
    HANDLE serviceEvent = nullptr;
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
    if (state == SERVICE_RUNNING) {
        if (probe.notifyServices) SetEvent(probe.serviceEvent);
        else probe.handler(probe.control, 0, nullptr, probe.context);
    }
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
    auto& probe = *Probe::active;
    ++probe.eventCalls;
    if (probe.eventFailure || (probe.serviceEventFailure && probe.eventCalls == 2)) {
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
void SetNotificationEvent(HANDLE event) { Probe::active->serviceEvent = event; }
void Shutdown() { Probe::active->serviceEvent = nullptr; }
}
namespace Addresses {
uint64_t Version(bool) { return 0; }
void Shutdown() {}
}
struct Ingest {
    static Ingest& Instance() { static Ingest value; return value; }
    void Attach(RuleStore*, void*, IngestMode, FirewallPolicy) { Probe::active->attached = true; }
    void Detach() { Probe::active->detached = true; }
    size_t FlushVerdicts() {
        auto& probe = *Probe::active;
        ++probe.serviceFlushes;
        probe.handler(probe.control, 0, nullptr, probe.context);
        return 0;
    }
};
struct FlowStore {
    static FlowStore& Instance() { static FlowStore value; return value; }
    void Enable(bool) {}
};

// Модель удаления службы: все обращения к SCM и ожидания остаются внутри теста.
struct RemovalProbe {
    DWORD state = SERVICE_RUNNING;
    bool completesStop = true;
    unsigned failQueryCall = 0, queries = 0;
    DWORD deleteError = ERROR_SUCCESS;
    unsigned stopCalls = 0, deleteCalls = 0, handles = 0;
    DWORD waited = 0;
    static inline RemovalProbe* active = nullptr;
};

SC_HANDLE WINAPI OpenScm(LPCWSTR, LPCWSTR, DWORD) {
    ++RemovalProbe::active->handles;
    return reinterpret_cast<SC_HANDLE>(1);
}
SC_HANDLE WINAPI OpenSvcHandle(SC_HANDLE, LPCWSTR, DWORD) {
    ++RemovalProbe::active->handles;
    return reinterpret_cast<SC_HANDLE>(2);
}
BOOL WINAPI CloseScmHandle(SC_HANDLE) {
    auto& probe = *RemovalProbe::active;
    Check(probe.handles != 0, "service handle closed twice");
    --probe.handles;
    return TRUE;
}
BOOL WINAPI QueryState(SC_HANDLE, SC_STATUS_TYPE, LPBYTE output, DWORD, LPDWORD needed) {
    auto& probe = *RemovalProbe::active;
    if (++probe.queries == probe.failQueryCall) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (probe.state == SERVICE_STOP_PENDING && probe.completesStop)
        probe.state = SERVICE_STOPPED;
    auto* status = reinterpret_cast<SERVICE_STATUS_PROCESS*>(output);
    *status = SERVICE_STATUS_PROCESS{};
    status->dwCurrentState = probe.state;
    *needed = sizeof(*status);
    return TRUE;
}
BOOL WINAPI Control(SC_HANDLE, DWORD control, LPSERVICE_STATUS) {
    auto& probe = *RemovalProbe::active;
    Check(control == SERVICE_CONTROL_STOP, "unexpected service control");
    ++probe.stopCalls;
    if (probe.state == SERVICE_START_PENDING) {
        SetLastError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
        return FALSE;
    }
    probe.state = SERVICE_STOP_PENDING;
    return TRUE;
}
BOOL WINAPI MarkForDeletion(SC_HANDLE) {
    auto& probe = *RemovalProbe::active;
    ++probe.deleteCalls;
    Check(probe.state == SERVICE_STOPPED, "service deletion preceded confirmed stop");
    if (probe.deleteError != ERROR_SUCCESS) {
        SetLastError(probe.deleteError);
        return FALSE;
    }
    return TRUE;
}
void WINAPI Wait(DWORD milliseconds) { RemovalProbe::active->waited += milliseconds; }
} // namespace ServiceShutdownTests

#define OpenSCManagerW ServiceShutdownTests::OpenScm
#define OpenServiceW ServiceShutdownTests::OpenSvcHandle
#define CloseServiceHandle ServiceShutdownTests::CloseScmHandle
#define QueryServiceStatusEx ServiceShutdownTests::QueryState
#define ControlService ServiceShutdownTests::Control
#define DeleteService ServiceShutdownTests::MarkForDeletion
#define Sleep ServiceShutdownTests::Wait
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
#undef Sleep
#undef DeleteService
#undef ControlService
#undef QueryServiceStatusEx
#undef CloseServiceHandle
#undef OpenServiceW
#undef OpenSCManagerW

namespace ServiceShutdownTests {
void RunRemoval() {
    struct Case {
        const char* name;
        DWORD state;
        bool completesStop;
        unsigned failQueryCall;
        DWORD deleteError;
        std::wstring expectedError;
        unsigned stopCalls, deleteCalls;
    };
    const std::wstring denied = FormatWinError(ERROR_ACCESS_DENIED);
    const Case cases[] = {
        {"normal_stop", SERVICE_RUNNING, true, 0, ERROR_SUCCESS, L"", 1, 1},
        {"already_stopped", SERVICE_STOPPED, true, 0, ERROR_SUCCESS, L"", 0, 1},
        {"startup_stop_rejected", SERVICE_START_PENDING, false, 0, ERROR_SUCCESS,
         FormatWinError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL), 1, 0},
        {"stop_timeout", SERVICE_RUNNING, false, 0, ERROR_SUCCESS,
         LoadStringRes(IDS_SVCERR_TIMEOUT), 1, 0},
        {"initial_status_failed", SERVICE_RUNNING, true, 1, ERROR_SUCCESS, denied, 0, 0},
        {"wait_status_failed", SERVICE_RUNNING, true, 2, ERROR_SUCCESS, denied, 1, 0},
        {"delete_denied", SERVICE_RUNNING, true, 0, ERROR_ACCESS_DENIED, denied, 1, 1},
        {"already_deleting", SERVICE_RUNNING, true, 0, ERROR_SERVICE_MARKED_FOR_DELETE,
         LoadStringRes(IDS_SVCERR_ALREADY_DELETING), 1, 1}
    };
    for (const auto& test : cases) {
        RemovalProbe probe;
        probe.state = test.state;
        probe.completesStop = test.completesStop;
        probe.failQueryCall = test.failQueryCall;
        probe.deleteError = test.deleteError;
        RemovalProbe::active = &probe;
        std::wstring error = L"previous error";
        const bool removed = FirewallX::ServiceRemove(error);
        Check(removed == test.expectedError.empty() && error == test.expectedError, test.name);
        Check(probe.stopCalls == test.stopCalls && probe.deleteCalls == test.deleteCalls,
              "service removal issued unexpected SCM calls");
        Check(probe.handles == 0, "service removal leaked SCM handles");
        if (!test.completesStop && test.state == SERVICE_RUNNING)
            Check(probe.waited >= FirewallX::kWaitTotalMs, "service removal did not wait for stop");
        RemovalProbe::active = nullptr;
        std::cout << test.name << ": OK\n";
    }
}

void Run() {
    RunRemoval();
    for (DWORD control : {SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN}) {
        for (bool preserve : {false, true})
        for (bool notifyServices : {false, true}) {
            for (unsigned failure = 0; failure != 5; ++failure) {
                if (control == SERVICE_CONTROL_SHUTDOWN && failure) continue;
                Probe probe;
                probe.control = control;
                probe.notifyServices = notifyServices;
                probe.preserve = preserve || control == SERVICE_CONTROL_SHUTDOWN;
                probe.protectionError = failure == 1 ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
                probe.eventFailure = failure == 2;
                probe.serviceEventFailure = failure == 4;
                probe.driverFailure = failure == 3;
                probe.expectedError = (failure == 2 || failure == 4) ? ERROR_NOT_ENOUGH_MEMORY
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
                      std::count(probe.states.begin(), probe.states.end(), DWORD{SERVICE_STOPPED}) == 1,
                      "service reported an invalid shutdown status sequence");
                Check(probe.started == (failure == 0 || failure == 3) && probe.attached == probe.started,
                      "service started transport after an initialization failure");
                Check(probe.serviceFlushes == (notifyServices && !failure ? 1u : 0u),
                      "service did not wake on a ready SCM snapshot before shutdown");
                Check(!probe.serviceEvent, "service retained the SCM notification event after shutdown");
                desktop.reset();
                Probe::active = nullptr;
            }
        }
    }
}
} // namespace ServiceShutdownTests
