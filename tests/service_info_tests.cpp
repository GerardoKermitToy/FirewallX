#include "ServiceInfo.h"
#include "AppInfo.h"
#include "StringRes.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

namespace fixture {
void Check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
template<class Predicate>
void WaitUntil(Predicate predicate) {
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (!predicate()) {
        Check(GetTickCount64() < deadline, "timed out waiting for service monitor");
        Sleep(1);
    }
}

struct Handle { std::wstring name; };
struct Registration {
    Handle* handle;
    SC_EVENT_TYPE type;
    PSC_NOTIFICATION_CALLBACK callback;
    void* context;
    unsigned callbacks = 0;
};
std::mutex mutex;
std::condition_variable callbackDone;
std::vector<ServiceEntry> rows;
std::vector<Registration*> registrations;
std::wstring deniedService;
std::wstring deletingService;
std::function<void()> enumerationHook;
std::function<void()> subscriptionHook;
DWORD enumerationError = ERROR_SUCCESS;
std::atomic<unsigned> handles{0}, activeEnumerations{0}, fullEnumerations{0};
std::atomic<unsigned> subscribeCalls{0}, recoveryWaits{0}, idleWaits{0};
std::atomic<bool> fastRecovery{false}, notifyOnUnsubscribe{false};
thread_local bool inCallback = false;

ServiceEntry Service(const wchar_t* name, DWORD pid = 0) {
    ServiceEntry entry;
    entry.name = entry.display = name;
    entry.pid = pid;
    entry.state = pid ? SERVICE_RUNNING : SERVICE_STOPPED;
    entry.type = SERVICE_WIN32_SHARE_PROCESS;
    return entry;
}
void Reset(std::vector<ServiceEntry> initial) {
    std::lock_guard lock(mutex);
    Check(registrations.empty() && !handles, "leaked service handles or subscriptions");
    rows = std::move(initial);
    deniedService.clear();
    deletingService.clear();
    enumerationHook = subscriptionHook = {};
    enumerationError = ERROR_SUCCESS;
    activeEnumerations = fullEnumerations = subscribeCalls = recoveryWaits = idleWaits = 0;
    fastRecovery = notifyOnUnsubscribe = false;
}
void State(const wchar_t* name, DWORD pid, DWORD state) {
    std::lock_guard lock(mutex);
    for (auto& entry : rows) {
        if (entry.name != name) continue;
        entry.pid = pid;
        entry.state = state;
        return;
    }
    Check(false, "fixture service not found");
}
size_t SubscriptionCount() {
    std::lock_guard lock(mutex);
    return registrations.size();
}
void Emit(SC_EVENT_TYPE type, const wchar_t* name, DWORD notify) {
    std::vector<Registration*> callbacks;
    {
        std::lock_guard lock(mutex);
        for (auto* registration : registrations) {
            if (registration->type == type && registration->handle->name == name) {
                ++registration->callbacks;
                callbacks.push_back(registration);
            }
        }
    }
    Check(!callbacks.empty(), "missing fixture subscription");
    for (auto* registration : callbacks) {
        inCallback = true;
        registration->callback(notify, registration->context);
        inCallback = false;
        std::lock_guard lock(mutex);
        --registration->callbacks;
        callbackDone.notify_all();
    }
}

SC_HANDLE WINAPI OpenManager(LPCWSTR, LPCWSTR, DWORD access) {
    Check((access & (SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)) ==
        (SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE), "incomplete SCM access rights");
    ++handles;
    return reinterpret_cast<SC_HANDLE>(new Handle{});
}
SC_HANDLE WINAPI OpenNamedService(SC_HANDLE manager, LPCWSTR name, DWORD access) {
    Check(!inCallback && manager && access == SERVICE_QUERY_STATUS,
        "SCM work in callback or excessive service access rights");
    std::lock_guard lock(mutex);
    DWORD error = ERROR_SERVICE_DOES_NOT_EXIST;
    if (deniedService == name) error = ERROR_ACCESS_DENIED;
    else if (deletingService == name) error = ERROR_SERVICE_MARKED_FOR_DELETE;
    else for (const auto& row : rows) {
        if (row.name != name) continue;
        ++handles;
        return reinterpret_cast<SC_HANDLE>(new Handle{ name });
    }
    SetLastError(error);
    return nullptr;
}
BOOL WINAPI CloseService(SC_HANDLE service) {
    Check(!inCallback, "service handle closed inside callback");
    std::lock_guard lock(mutex);
    auto* handle = reinterpret_cast<Handle*>(service);
    for (const auto* registration : registrations)
        Check(registration->handle != handle, "handle closed before unsubscribe");
    delete handle;
    --handles;
    return TRUE;
}
BOOL WINAPI Enumerate(SC_HANDLE, SC_ENUM_TYPE, DWORD type, DWORD state,
    LPBYTE buffer, DWORD bytes, LPDWORD needed, LPDWORD returned,
    LPDWORD resume, LPCWSTR) {
    Check(!inCallback && type == SERVICE_WIN32, "invalid enumeration or RPC in callback");
    if (state == SERVICE_STATE_ALL) ++fullEnumerations;
    else { Check(state == SERVICE_ACTIVE, "unexpected service filter"); ++activeEnumerations; }
    std::vector<ServiceEntry> source;
    std::function<void()> hook;
    {
        std::lock_guard lock(mutex);
        if (enumerationError) {
            SetLastError(enumerationError);
            return FALSE;
        }
        source = rows;
        if (state == SERVICE_ACTIVE) hook = std::exchange(enumerationHook, {});
    }
    if (hook) hook();
    if (state == SERVICE_ACTIVE)
        std::erase_if(source, [](const auto& entry) { return entry.state == SERVICE_STOPPED; });
    size_t required = source.size() * sizeof(ENUM_SERVICE_STATUS_PROCESSW);
    for (const auto& entry : source)
        required += (entry.name.size() + entry.display.size() + 2) * sizeof(wchar_t);
    *needed = static_cast<DWORD>(required);
    *returned = 0;
    *resume = 0;
    if (bytes < required) { SetLastError(ERROR_MORE_DATA); return FALSE; }
    auto* output = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer);
    auto* strings = reinterpret_cast<wchar_t*>(output + source.size());
    for (size_t i = 0; i < source.size(); ++i) {
        output[i] = {};
        const auto copy = [&](const std::wstring& value) {
            auto* begin = strings;
            strings = std::copy(value.begin(), value.end(), strings);
            *strings++ = 0;
            return begin;
        };
        output[i].lpServiceName = copy(source[i].name);
        output[i].lpDisplayName = copy(source[i].display);
        auto& status = output[i].ServiceStatusProcess;
        status.dwServiceType = source[i].type;
        status.dwCurrentState = source[i].state;
        status.dwProcessId = source[i].pid;
    }
    *returned = static_cast<DWORD>(source.size());
    return TRUE;
}
DWORD WINAPI Subscribe(SC_HANDLE service, SC_EVENT_TYPE type,
    PSC_NOTIFICATION_CALLBACK callback, void* context,
    PSC_NOTIFICATION_REGISTRATION* result) {
    Check(!inCallback, "subscription registered inside callback");
    ++subscribeCalls;
    std::function<void()> hook;
    {
        std::lock_guard lock(mutex);
        if (type == SC_EVENT_STATUS_CHANGE) hook = std::exchange(subscriptionHook, {});
    }
    // Изменение перед регистрацией не доставляется callback: его должен
    // подхватить обязательный снимок после установки подписок.
    if (hook) hook();
    std::lock_guard lock(mutex);
    auto* registration = new Registration{
        reinterpret_cast<Handle*>(service), type, callback, context };
    registrations.push_back(registration);
    *result = reinterpret_cast<PSC_NOTIFICATION_REGISTRATION>(registration);
    return ERROR_SUCCESS;
}
VOID WINAPI Unsubscribe(PSC_NOTIFICATION_REGISTRATION value) {
    Check(!inCallback, "unsubscribe would deadlock inside callback");
    auto* registration = reinterpret_cast<Registration*>(value);
    std::unique_lock lock(mutex);
    std::erase(registrations, registration);
    callbackDone.wait(lock, [&]() { return registration->callbacks == 0; });
    lock.unlock();
    if (notifyOnUnsubscribe) {
        inCallback = true;
        registration->callback(0, registration->context);
        inCallback = false;
    }
    delete registration;
}
DWORD WINAPI Wait(HANDLE event, DWORD timeout) {
    if (timeout == INFINITE) ++idleWaits;
    else { ++recoveryWaits; if (fastRecovery) timeout = 10; }
    return WaitForSingleObject(event, timeout);
}
} // namespace fixture

// Подменяются только Windows API. Поток, публикация снимков и завершение
// callback настоящие; системные службы и их настройки тест не меняет.
#define OpenSCManagerW fixture::OpenManager
#define OpenServiceW fixture::OpenNamedService
#define CloseServiceHandle fixture::CloseService
#define EnumServicesStatusExW fixture::Enumerate
#define SubscribeServiceChangeNotifications fixture::Subscribe
#define UnsubscribeServiceChangeNotifications fixture::Unsubscribe
#define WaitForSingleObject fixture::Wait
#include "../ServiceInfo.cpp"
#undef WaitForSingleObject
#undef UnsubscribeServiceChangeNotifications
#undef SubscribeServiceChangeNotifications
#undef EnumServicesStatusExW
#undef CloseServiceHandle
#undef OpenServiceW
#undef OpenSCManagerW

std::wstring LoadStringRes(UINT) { return {}; }

namespace {
using namespace fixture;
void Ready(RuntimeManager& manager, size_t subscriptions) {
    WaitUntil([&]() { return manager.CurrentVersion() &&
        SubscriptionCount() == subscriptions && idleWaits.load() >= 2; });
}
void TestIdleAndStatus() {
    Reset({ Service(L"Stopped"), Service(L"SharedA", 20), Service(L"SharedB", 20) });
    RuntimeManager manager;
    manager.SetMonitoring(true);
    Ready(manager, 4);
    const unsigned active = activeEnumerations, full = fullEnumerations, subscriptions = subscribeCalls;
    const auto held = manager.ServicesOfPid(20, false);
    Sleep(1250);
    Check(activeEnumerations == active && fullEnumerations == full && !recoveryWaits,
        "healthy monitor still polls services");
    for (int i = 0; i < 1000; ++i) manager.ServicesOfPid(20, false);
    Check(activeEnumerations == active, "service lookup performed RPC");

    State(L"Stopped", 10, SERVICE_RUNNING);
    Emit(SC_EVENT_STATUS_CHANGE, L"Stopped", SERVICE_NOTIFY_RUNNING);
    WaitUntil([&]() { return manager.ServicesOfPid(10, false)->size() == 1; });
    Check(fullEnumerations == full && subscribeCalls == subscriptions,
        "ordinary status change rebuilt subscriptions");
    State(L"SharedA", 20, SERVICE_STOPPED);
    Emit(SC_EVENT_STATUS_CHANGE, L"SharedA", SERVICE_NOTIFY_STOPPED);
    WaitUntil([&]() { return manager.ServicesOfPid(20, false)->size() == 1; });
    Check(held->size() == 2, "published service lists were mutated");
    const uint64_t version = manager.Version(false);
    State(L"SharedB", 20, SERVICE_PAUSED);
    Emit(SC_EVENT_STATUS_CHANGE, L"SharedB", SERVICE_NOTIFY_PAUSED);
    WaitUntil([&]() { return manager.ServicesOfPid(20, false)->front().state == SERVICE_PAUSED; });
    Check(manager.Version(false) == version, "same PID mapping changed version");
    State(L"Stopped", 11, SERVICE_RUNNING);
    Emit(SC_EVENT_STATUS_CHANGE, L"Stopped", 0);
    WaitUntil([&]() { return manager.ServicesOfPid(11, false)->size() == 1; });
    Check(manager.ServicesOfPid(10, false)->empty(), "old PID survived a service restart");
}

void TestSubscriptionRace() {
    Reset({ Service(L"Racing") });
    subscriptionHook = []() { State(L"Racing", 50, SERVICE_RUNNING); };
    RuntimeManager manager;
    manager.SetMonitoring(true);
    Ready(manager, 2);
    Check(manager.ServicesOfPid(50, false)->size() == 1,
        "status change between enumeration and subscription was lost");
}

struct Event {
    HANDLE handle = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Event() { Check(handle != nullptr, "fixture event creation failed"); }
    ~Event() { CloseHandle(handle); }
    void Signal() { SetEvent(handle); }
    void Wait() { Check(WaitForSingleObject(handle, 5000) == WAIT_OBJECT_0, "fixture event timeout"); }
};
void TestTicketsAndCoalescing() {
    Reset({ Service(L"Changing", 60) });
    Event entered, release, secondEntered, secondRelease;
    RuntimeManager manager;
    manager.SetMonitoring(true);
    Ready(manager, 2);
    const unsigned before = activeEnumerations;
    {
        std::lock_guard lock(mutex);
        enumerationHook = [&]() { entered.Signal(); release.Wait(); };
    }
    const auto first = manager.RequestRefresh();
    entered.Wait();
    const auto second = manager.RequestRefresh();
    Check(first && second > first && manager.RequestRefresh() == second,
        "requests were not coalesced or a started enumeration accepted a later request");
    State(L"Changing", 61, SERVICE_RUNNING);
    for (int i = 0; i < 500; ++i)
        Emit(SC_EVENT_STATUS_CHANGE, L"Changing", SERVICE_NOTIFY_RUNNING);
    Check(activeEnumerations == before + 1, "callback enumerated services synchronously");
    {
        std::lock_guard lock(mutex);
        enumerationHook = [&]() { secondEntered.Signal(); secondRelease.Wait(); };
    }
    release.Signal();
    secondEntered.Wait();
    Check(manager.Snapshot()->refreshTicket == first && !manager.RefreshComplete(first) &&
          !manager.RefreshComplete(second) && !manager.CurrentVersion(),
        "notifications during enumeration left a stale snapshot usable for verdicts");
    secondRelease.Signal();
    WaitUntil([&]() { return manager.RefreshComplete(second); });
    Check(manager.ServicesOfPid(61, false)->size() == 1 && activeEnumerations == before + 2,
        "notifications during enumeration were lost or not coalesced");
}

void TestSnapshotFreshness() {
    Reset({ Service(L"ServiceA", 100), Service(L"ServiceB") });
    Event entered, release, secondEntered, secondRelease, changed;
    RuntimeManager manager;
    manager.SetNotificationEvent(changed.handle);
    manager.SetMonitoring(true);
    Ready(manager, 3);
    const auto completedTicket = manager.RequestRefresh();
    WaitUntil([&]() { return manager.RefreshComplete(completedTicket); });
    const auto originalRevision = manager.CurrentVersion();
    Check(originalRevision != 0, "initial snapshot is not usable for verdicts");
    {
        std::lock_guard lock(mutex);
        enumerationHook = [&]() { entered.Signal(); release.Wait(); };
    }
    const auto ticket = manager.RequestRefresh();
    entered.Wait();
    // Перечисление уже скопировало старый состав A. Callback обязан сразу
    // запретить его использование, не дожидаясь освобождения worker.
    State(L"ServiceB", 100, SERVICE_RUNNING);
    Emit(SC_EVENT_STATUS_CHANGE, L"ServiceB", SERVICE_NOTIFY_RUNNING);
    Check(!manager.CurrentVersion() && !manager.RefreshComplete(completedTicket) &&
              manager.ServicesOfPid(100, false)->size() == 1,
          "SCM callback did not immediately invalidate the old shared-process snapshot");
    {
        std::lock_guard lock(mutex);
        enumerationHook = [&]() { secondEntered.Signal(); secondRelease.Wait(); };
    }
    release.Signal();
    secondEntered.Wait();
    Check(!manager.CurrentVersion() && !manager.RefreshComplete(ticket) &&
              manager.ServicesOfPid(100, false)->size() == 1,
          "publication of an enumeration started before notification cleared the dirty state");
    ResetEvent(changed.handle);
    secondRelease.Signal();
    changed.Wait();
    WaitUntil([&]() { return manager.CurrentVersion() && manager.RefreshComplete(ticket); });
    Check(manager.ServicesOfPid(100, false)->size() == 2 &&
              manager.CurrentVersion() != originalRevision,
          "fresh snapshot did not include both services of the shared process");

    const auto semanticVersion = manager.Version(false);
    const auto revision = manager.CurrentVersion();
    ResetEvent(changed.handle);
    State(L"ServiceA", 100, SERVICE_PAUSED);
    Emit(SC_EVENT_STATUS_CHANGE, L"ServiceA", SERVICE_NOTIFY_PAUSED);
    changed.Wait();
    WaitUntil([&]() { return manager.CurrentVersion() && manager.CurrentVersion() != revision; });
    Check(manager.Version(false) == semanticVersion,
          "freshness recovery unnecessarily changed the semantic service mapping version");

    fastRecovery = true;
    const auto previous = manager.Snapshot();
    {
        std::lock_guard lock(mutex);
        enumerationError = RPC_S_SERVER_UNAVAILABLE;
    }
    Emit(SC_EVENT_STATUS_CHANGE, L"ServiceA", SERVICE_NOTIFY_RUNNING);
    WaitUntil([]() { return recoveryWaits.load() != 0; });
    Check(!manager.CurrentVersion() && manager.Snapshot() == previous,
          "failed refresh made a stale snapshot usable for verdicts");
    {
        std::lock_guard lock(mutex);
        enumerationError = ERROR_SUCCESS;
    }
    WaitUntil([&]() { return manager.CurrentVersion() != 0; });
    manager.SetMonitoring(false);
    Check(!manager.CurrentVersion(), "disabled subscriptions left an old snapshot trusted");
}

void TestDatabaseAndLifecycle() {
    Reset({ Service(L"Original", 70) });
    RuntimeManager manager;
    manager.SetMonitoring(true);
    Ready(manager, 2);
    {
        std::lock_guard lock(mutex);
        rows.push_back(Service(L"Added"));
    }
    Emit(SC_EVENT_DATABASE_CHANGE, L"", SERVICE_NOTIFY_CREATED);
    WaitUntil([]() { return SubscriptionCount() == 3; });
    State(L"Added", 71, SERVICE_RUNNING);
    Emit(SC_EVENT_STATUS_CHANGE, L"Added", SERVICE_NOTIFY_RUNNING);
    WaitUntil([&]() { return manager.ServicesOfPid(71, false)->size() == 1; });
    {
        std::lock_guard lock(mutex);
        deletingService = L"Added";
    }
    Emit(SC_EVENT_STATUS_CHANGE, L"Added", SERVICE_NOTIFY_DELETE_PENDING);
    WaitUntil([]() { return SubscriptionCount() == 2 && handles == 3; });
    {
        std::lock_guard lock(mutex);
        std::erase_if(rows, [](const auto& row) { return row.name == L"Added"; });
        deletingService.clear();
    }
    Emit(SC_EVENT_DATABASE_CHANGE, L"", SERVICE_NOTIFY_DELETED);
    WaitUntil([&]() { return manager.ServicesOfPid(71, false)->empty(); });

    manager.SetMonitoring(false);
    WaitUntil([]() { return SubscriptionCount() == 0; });
    const unsigned before = activeEnumerations;
    Sleep(50);
    Check(activeEnumerations == before, "disabled monitor still enumerates services");
    State(L"Original", 72, SERVICE_RUNNING);
    manager.SetMonitoring(true);
    WaitUntil([&]() { return SubscriptionCount() == 2 && manager.ServicesOfPid(72, false)->size() == 1; });
    notifyOnUnsubscribe = true;
    manager.Shutdown();
    manager.Shutdown();
    Check(!SubscriptionCount() && !handles && !manager.RequestRefresh(),
        "shutdown leaked resources or accepted a refresh request");
}

void TestOwnServiceRoute() {
    const wchar_t* own = AppInfo::kServiceName;
    Reset({ Service(own), Service(L"Unrelated", 90) });
    RuntimeManager manager;
    bool expected = true;
    Check(!manager.OwnServiceExpected(expected) && !expected,
        "uninitialized own-service snapshot was treated as ready");
    Event changed;
    manager.SetOwnServiceNotification(changed.handle);
    changed.Wait();
    ResetEvent(changed.handle);
    manager.SetMonitoring(true);
    changed.Wait();
    Ready(manager, 3);
    Check(manager.OwnServiceExpected(expected) && !expected,
        "stopped own service selected the proxy route");
    ResetEvent(changed.handle);

    const unsigned reads = activeEnumerations;
    for (unsigned i = 0; i < 1000; ++i)
        Check(manager.OwnServiceExpected(expected) && !expected,
            "cached own-service state changed");
    Check(activeEnumerations == reads, "own-service lookup performed RPC");

    State(own, 0, SERVICE_START_PENDING);
    Emit(SC_EVENT_STATUS_CHANGE, own, SERVICE_NOTIFY_START_PENDING);
    changed.Wait();
    Check(manager.OwnServiceExpected(expected) && expected,
        "START_PENDING without a PID failed to select the proxy route");
    ResetEvent(changed.handle);
    State(own, 91, SERVICE_RUNNING);
    Emit(SC_EVENT_STATUS_CHANGE, own, SERVICE_NOTIFY_RUNNING);
    WaitUntil([&]() { return !manager.ServicesOfPid(91, false)->empty(); });
    Check(WaitForSingleObject(changed.handle, 0) == WAIT_TIMEOUT,
        "pending-to-running woke an unchanged proxy route");

    State(L"Unrelated", 92, SERVICE_RUNNING);
    Emit(SC_EVENT_STATUS_CHANGE, L"Unrelated", SERVICE_NOTIFY_RUNNING);
    WaitUntil([&]() { return !manager.ServicesOfPid(92, false)->empty(); });
    Check(WaitForSingleObject(changed.handle, 0) == WAIT_TIMEOUT,
        "unrelated service woke the NDIS route");

    State(own, 91, SERVICE_STOP_PENDING);
    Emit(SC_EVENT_STATUS_CHANGE, own, SERVICE_NOTIFY_STOP_PENDING);
    const auto ticket = manager.RequestRefresh();
    WaitUntil([&]() { return manager.RefreshComplete(ticket); });
    Check(manager.OwnServiceExpected(expected) && expected &&
        WaitForSingleObject(changed.handle, 0) == WAIT_TIMEOUT,
        "STOP_PENDING abandoned the service before it released the driver");
    State(own, 0, SERVICE_STOPPED);
    Emit(SC_EVENT_STATUS_CHANGE, own, SERVICE_NOTIFY_STOPPED);
    changed.Wait();
    Check(manager.OwnServiceExpected(expected) && !expected,
        "service stop did not wake the direct route");

    manager.SetOwnServiceNotification(nullptr);
    ResetEvent(changed.handle);
    State(own, 93, SERVICE_RUNNING);
    Emit(SC_EVENT_STATUS_CHANGE, own, SERVICE_NOTIFY_RUNNING);
    WaitUntil([&]() { return !manager.ServicesOfPid(93, false)->empty(); });
    Check(WaitForSingleObject(changed.handle, 0) == WAIT_TIMEOUT,
        "detached own-service event was still signalled");
    manager.SetOwnServiceNotification(changed.handle);
    changed.Wait();
    Check(manager.OwnServiceExpected(expected) && expected,
        "restarted NDIS observer missed an already running service");
    ResetEvent(changed.handle);
    {
        std::lock_guard lock(mutex);
        std::erase_if(rows, [&](const auto& entry) { return entry.name == own; });
    }
    Emit(SC_EVENT_DATABASE_CHANGE, L"", SERVICE_NOTIFY_DELETED);
    changed.Wait();
    Check(manager.OwnServiceExpected(expected) && !expected,
        "deleted own service left the proxy route selected");
    manager.SetOwnServiceNotification(nullptr);
}

void TestFailureRecovery() {
    Reset({ Service(L"Recovering", 80), Service(L"Denied", 81) });
    fastRecovery = true;
    deniedService = L"Denied";
    RuntimeManager manager;
    manager.SetMonitoring(true);
    WaitUntil([&]() { return manager.Snapshot()->valid && recoveryWaits.load() != 0; });
    Check(SubscriptionCount() == 2 && manager.ServicesOfPid(81, false)->size() == 1,
        "partial subscription discarded a complete snapshot");
    {
        std::lock_guard lock(mutex);
        deniedService.clear();
    }
    WaitUntil([]() { return SubscriptionCount() == 3; });
    const auto ticket = manager.RequestRefresh();
    WaitUntil([&]() { return manager.RefreshComplete(ticket); });
    Sleep(30);
    const unsigned retries = recoveryWaits, active = activeEnumerations;
    Sleep(50);
    Check(recoveryWaits == retries && activeEnumerations == active,
        "monitor kept retrying after subscription recovery");
    const auto previous = manager.Snapshot();
    {
        std::lock_guard lock(mutex);
        enumerationError = RPC_S_SERVER_UNAVAILABLE;
    }
    const auto failedTicket = manager.RequestRefresh();
    WaitUntil([&]() { return activeEnumerations > active; });
    Check(manager.Snapshot() == previous && !manager.RefreshComplete(failedTicket),
        "failed enumeration replaced the last complete snapshot or completed a ticket");
    {
        std::lock_guard lock(mutex);
        enumerationError = ERROR_SUCCESS;
    }
    WaitUntil([&]() { return manager.RefreshComplete(failedTicket) && SubscriptionCount() == 3; });
}
} // namespace

int main() {
    try {
        TestIdleAndStatus();
        TestSubscriptionRace();
        TestTicketsAndCoalescing();
        TestSnapshotFreshness();
        TestDatabaseAndLifecycle();
        TestOwnServiceRoute();
        TestFailureRecovery();
        Check(!SubscriptionCount() && !handles, "final service monitor resource leak");
        std::cout << "Service notification tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
