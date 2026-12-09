#include "SingleInstance.h"
#include "AppInfo.h"
#include <sddl.h>

namespace FirewallX {

namespace {

bool RequestActivation(HANDLE event) {
    // Поиск окна нужен только для передачи права на передний план в том же
    // сеансе. Сам запрос не зависит ни от наличия окна, ни от сеанса отправителя.
    if (HWND window = FindWindowW(AppInfo::kMainWindowClass, nullptr)) {
        DWORD pid = 0;
        GetWindowThreadProcessId(window, &pid);
        if (pid) AllowSetForegroundWindow(pid);
    }
    return SetEvent(event) != FALSE;
}

void CALLBACK OnActivation(void* context, BOOLEAN) {
    // Post не блокирует завершение ожидания, даже если UI занят диалогом.
    PostMessageW(static_cast<HWND>(context), SingleInstance::ActivateMessage(), 0, 0);
}

} // namespace

UINT SingleInstance::ActivateMessage() {
    // Идентификатор одинаков во всех копиях; callback использует уже готовый static.
    static const UINT msg = RegisterWindowMessageW(AppInfo::kActivateMessage);
    return msg;
}

bool SingleInstance::ActivateRunning() {
    HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, AppInfo::kActivateEvent);
    if (!event) return false;
    const bool requested = RequestActivation(event);
    const DWORD error = requested ? ERROR_SUCCESS : GetLastError();
    CloseHandle(event);
    SetLastError(error);
    return requested;
}

bool SingleInstance::Acquire(bool activateExisting) {
    error_ = ERROR_SUCCESS;
    if (owned_) return true;

    // Повышенные оконные процессы разных пользователей должны открывать одни
    // объекты. Обычным процессам права на блокировку и активацию не выдаются.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) {
        error_ = GetLastError();
        return false;
    }
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    // Событие создаётся раньше мьютекса: проигравшая копия сразу может записать
    // запрос. Автосброс происходит только при получении, а не при создании окна.
    activation_ = CreateEventExW(&security, AppInfo::kActivateEvent, 0,
                                 SYNCHRONIZE | EVENT_MODIFY_STATE);
    if (activation_) {
        mutex_ = CreateMutexExW(&security, AppInfo::kInstanceMutex,
                                CREATE_MUTEX_INITIAL_OWNER, SYNCHRONIZE | MUTEX_MODIFY_STATE);
    }
    const DWORD creationError = GetLastError();
    LocalFree(descriptor);
    if (!activation_ || !mutex_) {
        error_ = creationError;
        Release();
        return false;
    }

    DWORD state = WAIT_OBJECT_0;
    if (creationError == ERROR_ALREADY_EXISTS) state = WaitForSingleObject(mutex_, 0);
    if (state == WAIT_OBJECT_0 || state == WAIT_ABANDONED) {
        // Объект мог пережить завершение владельца из-за дескриптора другой
        // запускающейся копии. Само его наличие не доказывает наличие владельца.
        owned_ = true;
        return true;
    }
    if (state != WAIT_TIMEOUT) error_ = GetLastError();
    else if (activateExisting && !RequestActivation(activation_)) error_ = GetLastError();
    Release();
    return false;
}

bool SingleInstance::Watch(HWND window) {
    error_ = ERROR_SUCCESS;
    StopWatching();
    if (!owned_ || !window) {
        error_ = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!ActivateMessage()) {
        error_ = GetLastError();
        return false;
    }
    if (!RegisterWaitForSingleObject(&wait_, activation_, OnActivation, window,
                                     INFINITE, WT_EXECUTEDEFAULT)) {
        error_ = GetLastError();
        return false;
    }
    return true;
}

void SingleInstance::StopWatching() {
    if (!wait_) return;
    // Callback только ставит сообщение в очередь, поэтому можно дождаться его
    // завершения до уничтожения окна, не создавая взаимной блокировки с UI.
    UnregisterWaitEx(wait_, INVALID_HANDLE_VALUE);
    wait_ = nullptr;
}

void SingleInstance::Release() {
    StopWatching();
    if (mutex_) {
        if (owned_) ReleaseMutex(mutex_);
        CloseHandle(mutex_);
        mutex_ = nullptr;
    }
    if (activation_) {
        CloseHandle(activation_);
        activation_ = nullptr;
    }
    owned_ = false;
}

} // namespace FirewallX
