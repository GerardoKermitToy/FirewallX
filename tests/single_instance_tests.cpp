#include "SingleInstance.h"
#include "AppInfo.h"
#include <sddl.h>
#include <cstdlib>
#include <iostream>
#include <string>

namespace Test {
void Check(bool value, const char* message) {
    if (!value) {
        std::cerr << message << ": " << GetLastError() << '\n';
        std::exit(2);
    }
}

std::wstring name, mutexName, eventName, windowClass;
HANDLE observed = nullptr;
unsigned received = 0;
bool failEvent = false, failMutex = false, failSignal = false, noWindow = false;

void Configure(const std::wstring& value) {
    name = value;
    mutexName = L"Global\\" + name + L".Mutex";
    eventName = L"Global\\" + name + L".Activate";
    windowClass = name + L".Window";
    received = 0;
    failEvent = failMutex = failSignal = noWindow = false;
}

HANDLE WINAPI CreateEvent(LPSECURITY_ATTRIBUTES security, LPCWSTR original,
                          DWORD flags, DWORD access) {
    Check(wcscmp(original, AppInfo::kActivateEvent) == 0 && flags == 0 &&
          access == (SYNCHRONIZE | EVENT_MODIFY_STATE), "activation event arguments");
    if (failEvent) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
    return ::CreateEventExW(security, eventName.c_str(), flags, access);
}

HANDLE WINAPI CreateMutex(LPSECURITY_ATTRIBUTES security, LPCWSTR original,
                          DWORD flags, DWORD access) {
    Check(wcscmp(original, AppInfo::kInstanceMutex) == 0 &&
          access == (SYNCHRONIZE | MUTEX_MODIFY_STATE), "instance mutex arguments");
    if (failMutex) { SetLastError(ERROR_ACCESS_DENIED); return nullptr; }
    return ::CreateMutexExW(security, mutexName.c_str(), flags, access);
}

HANDLE WINAPI OpenEvent(DWORD access, BOOL inherit, LPCWSTR original) {
    Check(wcscmp(original, AppInfo::kActivateEvent) == 0, "open activation event name");
    return ::OpenEventW(access, inherit, eventName.c_str());
}

BOOL WINAPI Signal(HANDLE event) {
    if (failSignal) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    return ::SetEvent(event);
}

HWND WINAPI FindWindow(LPCWSTR original, LPCWSTR title) {
    Check(wcscmp(original, AppInfo::kMainWindowClass) == 0, "window lookup class");
    return noWindow ? nullptr : ::FindWindowW(windowClass.c_str(), title);
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    if (message == FirewallX::SingleInstance::ActivateMessage()) {
        ++received;
        ShowWindow(window, SW_SHOW);
        Check(::SetEvent(observed) != FALSE, "record received activation");
        return 0;
    }
    return DefWindowProcW(window, message, wp, lp);
}

void PumpUntil(HANDLE event) {
    const ULONGLONG deadline = GetTickCount64() + 10000;
    for (;;) {
        const ULONGLONG now = GetTickCount64();
        Check(now < deadline, "activation message deadline");
        const DWORD ready = MsgWaitForMultipleObjectsEx(1, &event,
            static_cast<DWORD>(deadline - now), QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (ready == WAIT_OBJECT_0) return;
        Check(ready == WAIT_OBJECT_0 + 1, "wait for activation message");
        MSG message{};
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

HANDLE StartChild(const std::wstring& arguments) {
    wchar_t executable[32768]{};
    const DWORD size = GetModuleFileNameW(nullptr, executable,
                                          static_cast<DWORD>(std::size(executable)));
    Check(size && size < std::size(executable), "test executable path");
    std::wstring command = L"\"" + std::wstring(executable) + L"\" " + arguments;
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    Check(CreateProcessW(executable, command.data(), nullptr, nullptr, FALSE,
                         CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child),
          "start duplicate test process");
    CloseHandle(child.hThread);
    return child.hProcess;
}

DWORD Duplicate(unsigned mode) {
    HANDLE child = StartChild(L"--duplicate " + name + L" " + std::to_wstring(mode));
    // UI намеренно не прокачивается: отправитель не должен ждать его ответа.
    Check(WaitForSingleObject(child, 10000) == WAIT_OBJECT_0,
          "duplicate must exit without waiting for UI");
    DWORD result = 1;
    Check(GetExitCodeProcess(child, &result), "duplicate exit code");
    CloseHandle(child);
    return result;
}

struct Fixture {
    HWND window = nullptr;
    explicit Fixture(const std::wstring& value) {
        Configure(value);
        observed = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Check(observed != nullptr, "create observed event");
        WNDCLASSW cls{};
        cls.hInstance = GetModuleHandleW(nullptr);
        cls.lpfnWndProc = WindowProc;
        cls.lpszClassName = windowClass.c_str();
        Check(RegisterClassW(&cls) != 0, "register isolated window class");
        window = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, cls.lpszClassName,
            L"", WS_OVERLAPPEDWINDOW,
            0, 0, 0, 0, nullptr, nullptr, cls.hInstance, nullptr);
        Check(window != nullptr, "create isolated hidden window");
    }
    ~Fixture() {
        Check(DestroyWindow(window) != FALSE, "destroy isolated window");
        Check(UnregisterClassW(windowClass.c_str(), GetModuleHandleW(nullptr)) != FALSE,
              "unregister isolated window class");
        Check(CloseHandle(observed) != FALSE, "close observed event");
        observed = nullptr;
    }
    void CheckNoRequest() {
        HANDLE event = ::OpenEventW(SYNCHRONIZE, FALSE, eventName.c_str());
        Check(event && WaitForSingleObject(event, 0) == WAIT_TIMEOUT && received == 0,
              "duplicate must not request activation");
        CloseHandle(event);
    }
};

struct AbandonedMutex { HANDLE handle = nullptr; };
DWORD WINAPI AbandonMutex(void* data) {
    auto& context = *static_cast<AbandonedMutex*>(data);
    context.handle = ::CreateMutexExW(nullptr, mutexName.c_str(),
        CREATE_MUTEX_INITIAL_OWNER, SYNCHRONIZE | MUTEX_MODIFY_STATE);
    Check(context.handle != nullptr, "create abandoned mutex");
    // Дескриптор остаётся в процессе, но владеющий поток завершает работу.
    return 0;
}
} // namespace Test

// Настоящий SingleInstance; перенаправляются только уникальные имена объектов
// и явно проверяемые отказы API. Служба, драйвер и пользовательская БД не нужны.
#define CreateEventExW Test::CreateEvent
#define CreateMutexExW Test::CreateMutex
#define OpenEventW Test::OpenEvent
#define SetEvent Test::Signal
#define FindWindowW Test::FindWindow
#include "../SingleInstance.cpp"
#undef CreateEventExW
#undef CreateMutexExW
#undef OpenEventW
#undef SetEvent
#undef FindWindowW

int wmain(int argc, wchar_t** argv) {
    using Test::Check;
    if (argc == 4 && wcscmp(argv[1], L"--race") == 0) {
        Test::Configure(argv[2]);
        const std::wstring prefix = L"Local\\" + Test::name;
        HANDLE start = ::OpenEventW(SYNCHRONIZE, FALSE, (prefix + L".Start").c_str());
        HANDLE release = ::OpenEventW(SYNCHRONIZE, FALSE, (prefix + L".Release").c_str());
        HANDLE done = ::OpenEventW(EVENT_MODIFY_STATE, FALSE,
            (prefix + L".Done" + argv[3]).c_str());
        Check(start && release && done && WaitForSingleObject(start, 10000) == WAIT_OBJECT_0,
              "simultaneous launch barrier");
        FirewallX::SingleInstance candidate;
        const bool acquired = candidate.Acquire(false);
        const DWORD result = acquired ? 101 : candidate.error();
        Check(SetEvent(done) != FALSE, "record race acquisition");
        if (acquired) Check(WaitForSingleObject(release, 10000) == WAIT_OBJECT_0,
                            "keep first owner alive during race");
        CloseHandle(start);
        CloseHandle(release);
        CloseHandle(done);
        return static_cast<int>(result);
    }
    if (argc == 4 && wcscmp(argv[1], L"--duplicate") == 0) {
        Test::Configure(argv[2]);
        const unsigned mode = static_cast<unsigned>(wcstoul(argv[3], nullptr, 10));
        Test::noWindow = mode == 2;
        Test::failSignal = mode == 3;
        FirewallX::SingleInstance duplicate;
        // Это единственная ветка, разрешающая вызывающему коду запуск транспорта.
        if (duplicate.Acquire(mode != 0)) return 101;
        Check(!duplicate.owned(), "duplicate must not own the mutex");
        return static_cast<int>(duplicate.error());
    }
    Check(argc == 1, "test arguments");
    Check(std::wstring_view(AppInfo::kInstanceMutex).starts_with(L"Global\\") &&
          std::wstring_view(AppInfo::kActivateEvent).starts_with(L"Global\\"),
          "instance objects must be global");
    std::cout << "global_namespace: OK\n";
    const std::wstring base = L"FirewallX.SingleInstanceTests." +
        std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());

    {
        Test::Fixture fixture(base + L".race");
        const std::wstring prefix = L"Local\\" + Test::name;
        HANDLE start = ::CreateEventW(nullptr, TRUE, FALSE, (prefix + L".Start").c_str());
        HANDLE release = ::CreateEventW(nullptr, TRUE, FALSE, (prefix + L".Release").c_str());
        Check(start && release, "create simultaneous launch barriers");
        constexpr DWORD count = 6;
        HANDLE done[count]{}, children[count]{};
        for (DWORD i = 0; i != count; ++i) {
            done[i] = ::CreateEventW(nullptr, TRUE, FALSE,
                (prefix + L".Done" + std::to_wstring(i)).c_str());
            Check(done[i] != nullptr, "create race result event");
            children[i] = Test::StartChild(L"--race " + Test::name + L" " + std::to_wstring(i));
        }
        Check(SetEvent(start) &&
              WaitForMultipleObjects(count, done, TRUE, 10000) == WAIT_OBJECT_0,
              "all simultaneous copies must finish acquisition");
        Check(SetEvent(release) &&
              WaitForMultipleObjects(count, children, TRUE, 10000) == WAIT_OBJECT_0,
              "all simultaneous copies must exit");
        unsigned owners = 0;
        for (DWORD i = 0; i != count; ++i) {
            DWORD result = 1;
            Check(GetExitCodeProcess(children[i], &result) && (result == 0 || result == 101),
                  "simultaneous launch result");
            if (result == 101) ++owners;
            CloseHandle(children[i]);
            CloseHandle(done[i]);
        }
        CloseHandle(start);
        CloseHandle(release);
        Check(owners == 1, "only one simultaneous process may become owner");
        std::cout << "six_simultaneous_launches_one_owner: OK\n";
    }
    {
        Test::Fixture fixture(base + L".manual");
        FirewallX::SingleInstance owner;
        Check(owner.Acquire(false) && owner.owned() && owner.Watch(fixture.window), "first owner");
        Check(owner.Acquire(false), "repeated acquisition must be harmless");
        Check(Test::Duplicate(1) == 0, "manual duplicate must exit before transport");
        Test::PumpUntil(Test::observed);
        Check(Test::received == 1 && IsWindowVisible(fixture.window), "manual activation");
        owner.StopWatching();
        owner.StopWatching();
        std::cout << "manual_duplicate_and_busy_ui: OK\n";
    }
    {
        Test::Fixture fixture(base + L".tray");
        FirewallX::SingleInstance owner;
        Check(owner.Acquire(false), "tray owner");
        Check(Test::Duplicate(0) == 0, "tray duplicate exit");
        fixture.CheckNoRequest();
        std::cout << "start_in_tray_does_not_activate: OK\n";
    }
    {
        Test::Fixture fixture(base + L".late");
        FirewallX::SingleInstance owner;
        Check(owner.Acquire(false), "late owner");
        Check(Test::Duplicate(2) == 0 && Test::received == 0, "request before UI is ready");
        Check(owner.Watch(fixture.window), "watch after duplicate has exited");
        Test::PumpUntil(Test::observed);
        Check(Test::received == 1, "pending activation must survive sender exit");
        owner.StopWatching();
        Check(ResetEvent(Test::observed) != FALSE, "reset observed event");
        Check(FirewallX::SingleInstance::ActivateRunning(), "queue request without watcher");
        Check(owner.Watch(fixture.window), "restart watcher");
        Test::PumpUntil(Test::observed);
        Check(Test::received == 2, "queued activation after watcher restart");
        std::cout << "late_window_and_no_local_window_lookup: OK\n";
    }
    {
        Test::Fixture fixture(base + L".signal");
        FirewallX::SingleInstance owner;
        Check(owner.Acquire(false), "signal failure owner");
        Check(Test::Duplicate(3) == ERROR_ACCESS_DENIED, "failed request must report error");
        Test::failSignal = true;
        Check(!FirewallX::SingleInstance::ActivateRunning() && GetLastError() == ERROR_ACCESS_DENIED,
              "activation must not report false success");
        Test::failSignal = false;
        fixture.CheckNoRequest();
        std::cout << "activation_failure_is_not_success: OK\n";
    }
    for (unsigned fault = 0; fault != 2; ++fault) {
        Test::Fixture fixture(base + L".denied" + std::to_wstring(fault));
        FirewallX::SingleInstance candidate;
        Test::failEvent = fault == 0;
        Test::failMutex = fault == 1;
        Check(!candidate.Acquire() && !candidate.owned() &&
              candidate.error() == ERROR_ACCESS_DENIED, "creation failure must stop startup");
        Test::failEvent = Test::failMutex = false;
        Check(candidate.Acquire(false) && candidate.owned(), "retry after creation failure");
        candidate.Release();
        candidate.Release();
        std::cout << (fault == 0 ? "event_creation_denied" : "mutex_creation_denied") << ": OK\n";
    }
    {
        Test::Fixture fixture(base + L".real_denied");
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P", SDDL_REVISION_1, &descriptor, nullptr), "empty mutex DACL");
        SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
        HANDLE restricted = ::CreateMutexExW(&security, Test::mutexName.c_str(),
            CREATE_MUTEX_INITIAL_OWNER, SYNCHRONIZE | MUTEX_MODIFY_STATE);
        LocalFree(descriptor);
        Check(restricted != nullptr, "create isolated inaccessible mutex");
        FirewallX::SingleInstance duplicate;
        Check(!duplicate.Acquire(false) && !duplicate.owned() &&
              duplicate.error() == ERROR_ACCESS_DENIED,
              "real access denial must not permit duplicate startup");
        Check(ReleaseMutex(restricted) && CloseHandle(restricted), "close inaccessible mutex");
        std::cout << "real_windows_access_denied: OK\n";
    }
    {
        Test::Fixture fixture(base + L".unowned");
        HANDLE retained = ::CreateMutexExW(nullptr, Test::mutexName.c_str(), 0,
            SYNCHRONIZE | MUTEX_MODIFY_STATE);
        Check(retained != nullptr, "create unowned existing mutex");
        FirewallX::SingleInstance owner;
        Check(owner.Acquire(false) && owner.owned(), "take over unowned mutex");
        CloseHandle(retained);
        std::cout << "unowned_existing_mutex: OK\n";
    }
    {
        Test::Fixture fixture(base + L".abandoned");
        Test::AbandonedMutex context;
        HANDLE thread = CreateThread(nullptr, 0, Test::AbandonMutex, &context, 0, nullptr);
        Check(thread && WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0,
              "finish mutex owner thread");
        CloseHandle(thread);
        FirewallX::SingleInstance owner;
        Check(owner.Acquire(false) && owner.owned(), "take over abandoned mutex");
        CloseHandle(context.handle);
        std::cout << "abandoned_mutex: OK\n";
    }
    {
        Test::Fixture fixture(base + L".watch");
        FirewallX::SingleInstance owner;
        Check(!owner.Watch(fixture.window), "watch without ownership must fail");
        Check(owner.Acquire(false) && !owner.Watch(nullptr), "watch invalid window must fail");
        Check(owner.Watch(fixture.window) && owner.error() == ERROR_SUCCESS,
              "watch after validation error");
        owner.Release();
        Check(!owner.owned(), "release must drop ownership");
        Check(!FirewallX::SingleInstance::ActivateRunning(), "release must close activation event");
        std::cout << "watch_validation_and_cleanup: OK\n";
    }
    std::cout << "single instance tests passed\n";
    return 0;
}
