#pragma once
#include "AppRulesEditor.h"
#include "RuleDb.h"
#include "SocksProxy.h"
#include <winsqlite/winsqlite3.h>
#include <source_location>

namespace {
struct SocksEditorProbe {
    static inline SocksEditorProbe* active = nullptr;
    bool inspected = false, completed = false, correct = true;
    bool restoreEnabled = false, failPreparation = false, dismissedError = false, blockSocks = true;
    RuleStore* store = nullptr;
    unsigned sourceCalls = 0, firstFailureLine = 0, completions = 0;
    HWND window = nullptr;
    HANDLE stop = nullptr, ready = nullptr;
    std::wstring endpoint;
    UINT_PTR deadline = 0, errorTimer = 0;

    void Expect(bool value, std::source_location location = std::source_location::current()) {
        if (!value && !firstFailureLine) firstFailureLine = location.line();
        correct &= value;
    }
    void ExpectBusy() {
        Expect(IsWindow(window) != FALSE);
        for (HWND child = GetWindow(window, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
            wchar_t name[32]{};
            GetClassNameW(child, name, static_cast<int>(std::size(name)));
            if (_wcsicmp(name, L"Button") == 0) Expect(!IsWindowEnabled(child));
        }
        for (int id : {400, 412, 417, 419, 420})
            Expect(!IsWindowEnabled(GetDlgItem(window, id)));
        Expect((GetMenuState(GetSystemMenu(window, FALSE), SC_CLOSE, MF_BYCOMMAND) & MF_GRAYED) != 0);
    }
    void TryClosing() {
        SendMessageW(window, WM_COMMAND, IDOK, 0);
        SendMessageW(window, WM_COMMAND, IDCANCEL, 0);
        SendMessageW(window, WM_CLOSE, 0, 0);
        SendMessageW(window, WM_SYSCOMMAND, SC_CLOSE, 0);
        for (WPARAM key : {static_cast<WPARAM>(VK_ESCAPE), static_cast<WPARAM>(VK_RETURN)}) {
            MSG message{};
            message.hwnd = window;
            message.message = WM_KEYDOWN;
            message.wParam = key;
            IsDialogMessageW(window, &message);
        }
        ExpectBusy();
    }
    static DWORD Launch(const AppSocksSetting&, HANDLE&) { return ERROR_ACCESS_DENIED; }
    static DWORD Addresses(const std::wstring&, bool ipv6, SocksProxy::Addresses& addresses) {
        addresses.v4 = {10, 24, 25, 26};
        if (ipv6) addresses.v6[0] = 0xfd;
        return active->failPreparation ? ERROR_ADDRESS_NOT_ASSOCIATED : ERROR_SUCCESS;
    }
    static void CALLBACK Timeout(HWND, UINT, UINT_PTR timer, DWORD) {
        KillTimer(nullptr, timer);
        active->Expect(false);
        SetEvent(active->ready);
        PostMessageW(Ui::ModalWindow(), WM_COMMAND, IDCANCEL, 0);
    }
    static void CALLBACK DismissError(HWND, UINT, UINT_PTR timer, DWORD) {
        auto& probe = *active;
        HWND popup = Ui::ModalWindow();
        wchar_t name[32]{};
        GetClassNameW(popup, name, static_cast<int>(std::size(name)));
        if (!popup || popup == probe.window || wcscmp(name, L"#32770") != 0) return;
        KillTimer(nullptr, timer);
        probe.dismissedError = true;
        probe.ExpectBusy();
        SendMessageW(probe.window, WM_CLOSE, 0, 0);
        PostMessageW(popup, WM_COMMAND, IDCANCEL, 0);
    }
    static LRESULT CALLBACK Subclass(HWND window, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
        const LRESULT result = DefSubclassProc(window, message, wp, lp);
        if (message == WM_COMMAND && LOWORD(wp) == 421) {
            auto& probe = *active;
            probe.completed = true;
            if (++probe.completions == 2) {
                probe.Expect(probe.restoreEnabled && probe.sourceCalls == 3 &&
                             WaitForSingleObject(probe.stop, 0) == WAIT_TIMEOUT);
                return result;
            }
            for (int id : {IDOK, IDCANCEL, 400, 401, 402, 403, 404, 406, 410, 411})
                probe.Expect(IsWindowEnabled(GetDlgItem(window, id)) != FALSE);
            probe.Expect(!IsWindowEnabled(GetDlgItem(window, 405)));
            probe.Expect((GetMenuState(GetSystemMenu(window, FALSE), SC_CLOSE, MF_BYCOMMAND) & MF_GRAYED) == 0);
            if (probe.failPreparation) {
                probe.Expect(probe.dismissedError && probe.sourceCalls == 0);
                probe.Expect(SendDlgItemMessageW(window, 416, BM_GETCHECK, 0, 0) == BST_UNCHECKED);
                for (int id : {412, 416, 417, 418, 419, 420})
                    probe.Expect(IsWindowEnabled(GetDlgItem(window, id)) != FALSE);
                PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
            } else {
                probe.Expect(SendDlgItemMessageW(window, 416, BM_GETCHECK, 0, 0) == BST_CHECKED);
                for (int id : {412, 417, 418, 419, 420})
                    probe.Expect(!IsWindowEnabled(GetDlgItem(window, id)));
                probe.Expect(IsWindowEnabled(GetDlgItem(window, 414)) != FALSE &&
                             (SendDlgItemMessageW(window, 414, BM_GETCHECK, 0, 0) == BST_CHECKED) == probe.blockSocks);
                SendDlgItemMessageW(window, 414, BM_CLICK, 0, 0);
                probe.Expect(probe.store->GetSocksProxy(LR"(C:\SocksProxyTests\editor.exe)").blockOtherInterfaces ==
                             !probe.blockSocks && probe.sourceCalls == 1 &&
                             WaitForSingleObject(probe.stop, 0) == WAIT_TIMEOUT);
                probe.Expect(probe.sourceCalls == 1);
                SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
                probe.Expect(SendDlgItemMessageW(window, 416, BM_GETCHECK, 0, 0) == BST_UNCHECKED);
                probe.Expect(probe.sourceCalls == 2 && WaitForSingleObject(probe.stop, 0) ==
                             (probe.restoreEnabled ? WAIT_TIMEOUT : WAIT_OBJECT_0));
                for (int id : {412, 417, 418, 419, 420})
                    probe.Expect(IsWindowEnabled(GetDlgItem(window, id)) != FALSE);
                PostMessageW(window, probe.restoreEnabled ? WM_CLOSE : WM_COMMAND, probe.restoreEnabled ? 0 : IDOK, 0);
            }
        }
        return result;
    }
    static void CALLBACK Inspect(HWND, UINT, UINT_PTR timer, DWORD) {
        HWND window = Ui::ModalWindow();
        if (!window) return;
        KillTimer(nullptr, timer);
        auto& probe = *active;
        probe.window = window;
        probe.inspected = true;
        SetWindowSubclass(window, Subclass, 1, 0);
        if (!probe.restoreEnabled) {
            SetDlgItemTextW(window, 417, probe.endpoint.c_str());
            SetDlgItemTextW(window, 419, L"test user");
            SetDlgItemTextW(window, 420, L"test password");
            SendDlgItemMessageW(window, 418, BM_SETCHECK, BST_CHECKED, 0);
            SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
        }
        probe.Expect((GetWindowLongPtrW(GetDlgItem(window, 420), GWL_STYLE) & ES_PASSWORD) == 0);
        probe.Expect(SendDlgItemMessageW(window, 420, EM_GETPASSWORDCHAR, 0, 0) == 0);
        wchar_t password[64]{};
        GetDlgItemTextW(window, 420, password, static_cast<int>(std::size(password)));
        probe.Expect(wcscmp(password, L"test password") == 0);
        // Готовность ещё не опубликована: закрытие и любые кнопки запрещены.
        probe.Expect(SendDlgItemMessageW(window, 416, BM_GETCHECK, 0, 0) == BST_UNCHECKED);
        probe.ExpectBusy();
        probe.TryClosing();
        SendMessageW(window, WM_COMMAND, 401, 0);
        SendMessageW(window, WM_COMMAND, 404, 0);
        probe.Expect(ListView_GetItemCount(GetDlgItem(window, 400)) == 2);
        probe.Expect(probe.sourceCalls == 0 && WaitForSingleObject(probe.stop, 0) == WAIT_TIMEOUT);
        wchar_t caption[128]{};
        GetDlgItemTextW(window, 416, caption, static_cast<int>(std::size(caption)));
        probe.Expect(LoadStringRes(IDS_SOCKS_ENABLE) == caption);
        probe.deadline = SetTimer(nullptr, 0, 10000, Timeout);
        if (probe.failPreparation) probe.errorTimer = SetTimer(nullptr, 0, 10, DismissError);
        SetEvent(probe.ready);
    }
};

struct SocksRollbackProbe {
    static inline SocksRollbackProbe* active = nullptr;
    RuleStore* store = nullptr;
    AppSocksSetting original, changed;
    std::wstring originalName, changedName;
    HANDLE ready = nullptr, stop = nullptr, changedReady = nullptr, changedStop = nullptr;
    HWND window = nullptr;
    UINT_PTR deadline = 0, errorTimer = 0;
    unsigned action = 0, closeMode = 0, stage = 0, originalReads = 0;
    bool inspected = false, switched = false, closing = false, completed = false, correct = true;
    bool failRestoreOnce = false, dismissedError = false;

    void Expect(bool value) { correct &= value; }
    static DWORD Launch(const AppSocksSetting&, HANDLE&) { return ERROR_ACCESS_DENIED; }
    static DWORD Addresses(const std::wstring& name, bool ipv6, SocksProxy::Addresses& addresses) {
        auto& probe = *active;
        const bool original = name == probe.originalName;
        if (original) ++probe.originalReads;
        addresses.v4 = {10, 25, static_cast<uint8_t>(original ? 1 : 2),
                        static_cast<uint8_t>(original ? probe.originalReads : 1)};
        if (ipv6) addresses.v6[0] = 0xfd;
        return original && probe.failRestoreOnce && probe.originalReads == 2 ? ERROR_NOT_READY : ERROR_SUCCESS;
    }
    void EnableChanged() {
        SetDlgItemTextW(window, 417, changed.endpoint.c_str());
        SetDlgItemTextW(window, 419, changed.username.c_str());
        SetDlgItemTextW(window, 420, changed.password.c_str());
        SendDlgItemMessageW(window, 418, BM_SETCHECK, changed.ipv6 ? BST_CHECKED : BST_UNCHECKED, 0);
        SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
    }
    void Close() {
        closing = true;
        if (failRestoreOnce) errorTimer = SetTimer(nullptr, 0, 10, DismissError);
        if (action == 2) PostMessageW(window, WM_COMMAND, IDOK, 0);
        else if (closeMode == 0) PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
        else if (closeMode == 1) PostMessageW(window, WM_CLOSE, 0, 0);
        else if (closeMode == 2) PostMessageW(window, WM_SYSCOMMAND, SC_CLOSE, 0);
        else {
            MSG message{};
            message.hwnd = window;
            message.message = WM_KEYDOWN;
            message.wParam = VK_ESCAPE;
            IsDialogMessageW(window, &message);
        }
    }
    static void CALLBACK Timeout(HWND, UINT, UINT_PTR timer, DWORD) {
        KillTimer(nullptr, timer);
        active->correct = false;
        SetEvent(active->ready);
        PostMessageW(active->window, WM_COMMAND, IDOK, 0);
    }
    static void CALLBACK DismissError(HWND, UINT, UINT_PTR timer, DWORD) {
        auto& probe = *active;
        HWND popup = Ui::ModalWindow();
        wchar_t name[32]{};
        GetClassNameW(popup, name, static_cast<int>(std::size(name)));
        if (!popup || popup == probe.window || wcscmp(name, L"#32770") != 0) return;
        KillTimer(nullptr, timer);
        probe.dismissedError = true;
        probe.Expect(!IsWindowEnabled(GetDlgItem(probe.window, IDCANCEL)));
        SendMessageW(probe.window, WM_CLOSE, 0, 0);
        PostMessageW(popup, WM_COMMAND, IDCANCEL, 0);
    }
    static LRESULT CALLBACK Subclass(HWND window, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
        const LRESULT result = DefSubclassProc(window, message, wp, lp);
        if (message != WM_COMMAND || LOWORD(wp) != 421) return result;
        auto& probe = *active;
        if (probe.closing) {
            if (probe.failRestoreOnce && probe.originalReads == 2) {
                probe.Expect(probe.dismissedError && probe.store->GetSocksProxy(probe.original.appPath) == probe.changed);
                PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
                return result;
            }
            probe.completed = true;
            probe.Expect(probe.store->GetSocksProxy(probe.original.appPath) == probe.original);
            probe.Expect(probe.originalReads == (probe.failRestoreOnce ? 3u : 2u) &&
                         WaitForSingleObject(probe.stop, 0) == WAIT_TIMEOUT);
        } else if (probe.original.enabled && probe.stage++ == 0) {
            SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
            probe.Expect(!probe.store->GetSocksProxy(probe.original.appPath).enabled &&
                         WaitForSingleObject(probe.stop, 0) == WAIT_TIMEOUT);
            if (probe.action != 0) { probe.switched = true; probe.Close(); }
            else probe.EnableChanged();
        } else {
            probe.switched = true;
            probe.Expect(probe.store->GetSocksProxy(probe.original.appPath) == probe.changed &&
                         probe.store->GetPreferredInterface(probe.original.appPath).empty() &&
                         !probe.store->GetBlockOtherInterfaces(probe.original.appPath));
            if (probe.action != 0) SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
            probe.Close();
        }
        return result;
    }
    static void CALLBACK Inspect(HWND, UINT, UINT_PTR timer, DWORD) {
        HWND window = Ui::ModalWindow();
        if (!window) return;
        KillTimer(nullptr, timer);
        auto& probe = *active;
        probe.window = window;
        probe.inspected = true;
        SetWindowSubclass(window, Subclass, 2, 0);
        if (!probe.original.enabled) {
            // Даже изменённый в окне выбор не заменяет исходное предпочтение при отмене.
            SendDlgItemMessageW(window, 412, CB_SETCURSEL, 0, 0);
            SendMessageW(window, WM_COMMAND, MAKEWPARAM(412, CBN_SELCHANGE), 0);
            probe.EnableChanged();
        }
        probe.deadline = SetTimer(nullptr, 0, 10000, Timeout);
        SetEvent(probe.ready);
    }
};

void TestSocksProxyEditorRollback() {
    Check(net::SharedNetworkInterfaces().Refresh(), "cannot read interface snapshot for rollback tests");
    const auto snapshot = net::SharedNetworkInterfaces().GetSnapshot();
    const auto activeInterface = std::find_if(snapshot->interfaces.begin(), snapshot->interfaces.end(), [](const auto& entry) {
        return entry.up && entry.luid && !entry.name.empty();
    });
    Check(activeInterface != snapshot->interfaces.end(), "no active interface for rollback fixture");
    for (unsigned scenario = 0; scenario < 14; ++scenario) {
        SocksRollbackProbe probe;
        probe.original.appPath = LR"(C:\SocksProxyTests\rollback.exe)";
        const auto prefix = L"FX-Socks-Rollback-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(scenario);
        probe.original.endpoint = prefix + L".Original:1080";
        probe.original.username = L"original user";
        probe.original.password = L"original password";
        probe.original.ipv6 = true;
        probe.original.enabled = scenario >= 8;
        probe.failRestoreOnce = scenario == 13;
        probe.changed = probe.original;
        probe.changed.enabled = true;
        probe.changed.endpoint = prefix + L".Changed:2080";
        probe.changed.username = L"changed user";
        probe.changed.password = L"changed password";
        probe.changed.ipv6 = false;
        probe.closeMode = scenario % 4;
        probe.action = scenario == 7 || scenario == 12 ? 2 : scenario == 6 || scenario == 10 ? 1 : 0;
        const bool shared = scenario == 5;
        const std::wstring preferred = probe.original.enabled ? L"" : scenario == 2 || scenario == 3
            ? prefix + L" missing interface" : scenario == 4 ? activeInterface->name : L"";
        const bool block = !probe.original.enabled && (scenario == 1 || scenario == 3 || scenario == 4);
        Check(SocksProxy::InterfaceName(probe.original, probe.originalName) &&
              SocksProxy::InterfaceName(probe.changed, probe.changedName), "cannot build rollback aliases");
        probe.ready = CreateEventW(nullptr, TRUE, FALSE, (L"Global\\WintunSocks.Completed." + probe.originalName).c_str());
        probe.stop = CreateEventW(nullptr, TRUE, FALSE, (L"Global\\WintunSocks.Stop." + probe.originalName).c_str());
        probe.changedReady = CreateEventW(nullptr, TRUE, TRUE, (L"Global\\WintunSocks.Completed." + probe.changedName).c_str());
        probe.changedStop = CreateEventW(nullptr, TRUE, FALSE, (L"Global\\WintunSocks.Stop." + probe.changedName).c_str());
        Check(probe.ready && probe.stop && probe.changedReady && probe.changedStop, "cannot create rollback events");
        SocksProxy::PrepareHooks hooks{SocksRollbackProbe::Launch, SocksRollbackProbe::Addresses, 5000};
        SocksProxy::SetPrepareHooks(&hooks);
        SocksRollbackProbe::active = &probe;
        wchar_t directory[MAX_PATH]{}, database[MAX_PATH]{};
        Check(GetTempPathW(MAX_PATH, directory) && GetTempFileNameW(directory, L"fxs", 0, database),
              "cannot create rollback database");
        {
            RuleStore store;
            probe.store = &store;
            std::wstring error;
            Check(store.AttachDatabase(database, error), "cannot attach rollback database");
            SocksProxy::Addresses sources;
            uint64_t lastLuid = 0;
            store.SetAppInterfaceHandler([&](const auto& path, uint64_t luid) {
                if (path == probe.original.appPath) { lastLuid = luid; sources = {}; }
                return true;
            }, [] { return true; });
            store.SetAppSourceHandler([&](const auto& path, const auto& addresses) {
                if (path != probe.original.appPath) return ERROR_SUCCESS;
                sources = addresses;
                if (probe.closing && probe.action != 2) {
                    probe.Expect(!IsWindowEnabled(GetDlgItem(probe.window, IDOK)) &&
                                 !IsWindowEnabled(GetDlgItem(probe.window, IDCANCEL)));
                    SendMessageW(probe.window, WM_CLOSE, 0, 0);
                }
                return ERROR_SUCCESS;
            });
            SocksProxy::Addresses seed;
            seed.v4 = {10, 25, 1, 0};
            seed.v6[0] = 0xfd;
            Check(store.SetPreferredInterface(probe.original.appPath, preferred, block) &&
                  store.SetSocksProxy(probe.original, probe.original.enabled ? &seed : nullptr, error),
                  "cannot seed rollback settings");
            if (shared) {
                auto other = probe.changed;
                other.appPath += L".shared.exe";
                Check(store.SetSocksProxy(other, &seed, error), "cannot seed shared rollback tunnel");
            }
            const UINT_PTR timer = SetTimer(nullptr, 0, 20, SocksRollbackProbe::Inspect);
            Check(timer != 0, "cannot schedule SOCKS rollback test");
            const bool accepted = AppRulesEditor::Run(nullptr, GetModuleHandleW(nullptr), store,
                                                     probe.original.appPath, L"rollback.exe");
            KillTimer(nullptr, timer);
            if (probe.deadline) KillTimer(nullptr, probe.deadline);
            if (probe.errorTimer) KillTimer(nullptr, probe.errorTimer);
            auto expected = probe.original;
            if (probe.action == 2) { expected = probe.original.enabled ? probe.original : probe.changed; expected.enabled = false; }
            const auto saved = store.GetSocksProxy(probe.original.appPath);
            if (!probe.correct || saved != expected)
                std::cerr << "SOCKS rollback scenario=" << scenario << ", originalReads=" << probe.originalReads << '\n';
            Check(probe.correct && probe.inspected && probe.switched && accepted == (probe.action == 2) && saved == expected,
                  "SOCKS cancellation did not restore original settings or preserve OK");
            Check(store.GetPreferredInterface(probe.original.appPath) == (probe.action == 2 ? L"" : preferred) &&
                  store.GetBlockOtherInterfaces(probe.original.appPath) == (probe.action != 2 && block),
                  "SOCKS cancellation did not restore interface name and blocking flag");
            Check(WaitForSingleObject(probe.stop, 0) == (probe.original.enabled && probe.action == 2 ? WAIT_OBJECT_0 : WAIT_TIMEOUT),
                  "original tunnel stopped before confirmation or survived confirmed disable");
            Check(WaitForSingleObject(probe.changedStop, 0) == (shared || (probe.original.enabled && probe.action != 0)
                      ? WAIT_TIMEOUT : WAIT_OBJECT_0), "rollback stopped a shared tunnel or retained an unused one");
            Check(saved.enabled ? probe.completed && sources.v4[2] == 1 &&
                                  sources.v4[3] == (probe.failRestoreOnce ? 3 : 2) && sources.v6[0] == 0xfd
                                : sources.v4 == SocksProxy::Addresses{}.v4 && sources.v6 == SocksProxy::Addresses{}.v6,
                  "rollback did not clear new sources or reread the original tunnel addresses");
            if (!saved.enabled && !shared) {
                store.SetAppInterfacesActive(true);
                Check(lastLuid == (probe.action != 2 && preferred == activeInterface->name ? activeInterface->luid : 0),
                      "restored preference did not apply the current interface LUID");
            }
            RuleDb persisted;
            std::vector<AppSocksSetting> settings;
            std::vector<AppInterfaceSetting> interfaces;
            Check(persisted.OpenReadOnly(database, error) && persisted.LoadAppSocks(settings, error) &&
                  persisted.LoadAppInterfaces(interfaces, error), "cannot read persisted rollback settings");
            const auto stored = std::find_if(settings.begin(), settings.end(), [&](const auto& value) {
                return value.appPath == probe.original.appPath;
            });
            Check(stored != settings.end() && *stored == expected, "rollback was not persisted in the database");
            std::wstring storedInterface;
            bool storedBlock = false;
            // Имя и флажок читаются из двух таблиц отдельными строками.
            for (const auto& value : interfaces) {
                Check(value.appPath == probe.original.appPath, "rollback created another app's interface preference");
                if (!value.interfaceName.empty()) storedInterface = value.interfaceName;
                storedBlock |= value.blockOtherInterfaces;
            }
            Check(storedInterface == (probe.action == 2 ? L"" : preferred) && storedBlock == (probe.action != 2 && block),
                  "original interface preference was not persisted during rollback");
        }
        DeleteFileW(database);
        SocksRollbackProbe::active = nullptr;
        SocksProxy::SetPrepareHooks(nullptr);
        for (HANDLE event : {probe.ready, probe.stop, probe.changedReady, probe.changedStop}) CloseHandle(event);
    }
}

struct SocksApplyFailureProbe {
    static inline SocksApplyFailureProbe* active = nullptr;
    AppSocksSetting attempted;
    RuleStore* store = nullptr;
    std::wstring database;
    HWND window = nullptr;
    HANDLE ready = nullptr, stop = nullptr;
    UINT_PTR deadline = 0;
    unsigned stage = 1, launches = 0, reads = 0;
    bool failSave = false, shared = false, original = false, failRestore = false;
    bool completed = false, errorShown = false, correct = true;

    void Sql(const char* sql) {
        sqlite3* connection = nullptr;
        Check(sqlite3_open16(database.c_str(), &connection) == SQLITE_OK, "cannot open failed-enable fixture");
        const int result = sqlite3_exec(connection, sql, nullptr, nullptr, nullptr);
        sqlite3_close(connection);
        Check(result == SQLITE_OK, "cannot update failed-enable fixture");
    }
    static DWORD Launch(const AppSocksSetting& setting, HANDLE& process) {
        auto& probe = *active;
        ++probe.launches;
        std::wstring name;
        Check(SocksProxy::InterfaceName(setting, name), "cannot identify failed-enable tunnel");
        probe.ready = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE,
            (L"Global\\WintunSocks.Completed." + name).c_str());
        Check(probe.ready && SetEvent(probe.ready), "cannot publish failed-enable tunnel readiness");
        // Событие заменяет работающий дочерний процесс: настоящий прокси не запускается.
        process = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        return process ? ERROR_SUCCESS : GetLastError();
    }
    static DWORD Addresses(const std::wstring&, bool, SocksProxy::Addresses& addresses) {
        auto& probe = *active;
        ++probe.reads;
        addresses.v4 = {10, 27, 28, 29};
        if (probe.stage == 1 && probe.failSave) {
            probe.Sql("CREATE TRIGGER reject_failed_socks BEFORE INSERT ON app_socks "
                      "BEGIN SELECT RAISE(FAIL, 'isolated save failure'); END;");
        }
        return ERROR_SUCCESS;
    }
    bool StopIsCorrect() const {
        return WaitForSingleObject(stop, 0) == (shared || original ? WAIT_TIMEOUT : WAIT_OBJECT_0);
    }
    static LRESULT CALLBACK DismissError(int code, WPARAM wp, LPARAM lp) {
        if (code == HCBT_ACTIVATE) {
            auto& probe = *active;
            HWND popup = reinterpret_cast<HWND>(wp);
            wchar_t name[32]{};
            GetClassNameW(popup, name, static_cast<int>(std::size(name)));
            if (wcscmp(name, L"#32770") == 0 && GetWindow(popup, GW_OWNER) == probe.window) {
                probe.errorShown = true;
                probe.correct &= probe.StopIsCorrect() && !IsWindowEnabled(GetDlgItem(probe.window, IDCANCEL));
                PostMessageW(popup, WM_COMMAND, IDCANCEL, 0);
            }
        }
        return CallNextHookEx(nullptr, code, wp, lp);
    }
    static void CALLBACK Timeout(HWND, UINT, UINT_PTR timer, DWORD) {
        KillTimer(nullptr, timer);
        auto& probe = *active;
        probe.correct = false;
        if (HWND popup = Ui::ModalWindow(); popup && popup != probe.window)
            PostMessageW(popup, WM_COMMAND, IDCANCEL, 0);
        PostMessageW(probe.window, WM_COMMAND, IDCANCEL, 0);
    }
    static LRESULT CALLBACK Subclass(HWND window, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
        const LRESULT result = DefSubclassProc(window, message, wp, lp);
        if (message != WM_COMMAND || LOWORD(wp) != 421) return result;
        auto& probe = *active;
        if (probe.stage == 0) {
            probe.correct &= probe.store->GetSocksProxy(probe.attempted.appPath).enabled;
            SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
            probe.correct &= !probe.store->GetSocksProxy(probe.attempted.appPath).enabled &&
                             WaitForSingleObject(probe.stop, 0) == WAIT_TIMEOUT;
            probe.stage = 1;
            if (probe.failRestore) PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
            else SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
        } else if (probe.stage == 1) {
            probe.completed = true;
            probe.correct &= probe.errorShown && probe.StopIsCorrect() &&
                !probe.store->GetSocksProxy(probe.attempted.appPath).enabled &&
                SendDlgItemMessageW(window, 416, BM_GETCHECK, 0, 0) == BST_UNCHECKED;
            if (probe.failSave) probe.Sql("DROP TRIGGER reject_failed_socks;");
            probe.stage = 2;
            PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
        } else {
            probe.correct &= probe.original && probe.store->GetSocksProxy(probe.attempted.appPath).enabled &&
                             WaitForSingleObject(probe.stop, 0) == WAIT_TIMEOUT;
        }
        return result;
    }
    static void CALLBACK Inspect(HWND, UINT, UINT_PTR timer, DWORD) {
        HWND window = Ui::ModalWindow();
        if (!window) return;
        KillTimer(nullptr, timer);
        auto& probe = *active;
        probe.window = window;
        Check(SetWindowSubclass(window, Subclass, 4, 0), "cannot observe failed-enable editor");
        probe.deadline = SetTimer(nullptr, 0, 10000, Timeout);
        if (!probe.original) {
            SetDlgItemTextW(window, 417, probe.attempted.endpoint.c_str());
            SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
        } else SetEvent(probe.ready);
    }
};

void TestSocksProxyEditorApplyFailures() {
    for (unsigned scenario = 0; scenario < 8; ++scenario) {
        SocksApplyFailureProbe probe;
        probe.failSave = (scenario & 1) != 0;
        probe.shared = scenario == 2 || scenario == 3;
        probe.original = scenario >= 4;
        probe.failRestore = scenario >= 6;
        probe.stage = probe.original ? 0 : 1;
        probe.attempted.appPath = LR"(C:\SocksProxyTests\failed-enable.exe)";
        probe.attempted.endpoint = L"FX-Socks-Apply-Failure-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                                   std::to_wstring(scenario) + L".example:1080";
        probe.attempted.enabled = true;
        std::wstring name;
        Check(SocksProxy::InterfaceName(probe.attempted, name), "cannot identify failed-enable fixture");
        probe.stop = CreateEventW(nullptr, TRUE, FALSE, (L"Global\\WintunSocks.Stop." + name).c_str());
        if (probe.shared || probe.original)
            probe.ready = CreateEventW(nullptr, TRUE, probe.shared ? TRUE : FALSE,
                (L"Global\\WintunSocks.Completed." + name).c_str());
        Check(probe.stop && (!(probe.shared || probe.original) || probe.ready), "cannot create failed-enable events");
        wchar_t directory[MAX_PATH]{}, database[MAX_PATH]{};
        Check(GetTempPathW(MAX_PATH, directory) && GetTempFileNameW(directory, L"fxs", 0, database),
              "cannot create failed-enable database");
        probe.database = database;
        SocksApplyFailureProbe::active = &probe;
        SocksProxy::PrepareHooks hooks{SocksApplyFailureProbe::Launch, SocksApplyFailureProbe::Addresses, 5000};
        SocksProxy::SetPrepareHooks(&hooks);
        {
            RuleStore store;
            probe.store = &store;
            std::wstring error;
            Check(store.AttachDatabase(database, error), "cannot attach failed-enable database");
            store.SetAppInterfaceHandler([](const auto&, uint64_t) { return true; }, [] { return true; });
            store.SetAppSourceHandler([&](const auto& path, const auto& addresses) -> DWORD {
                return path == probe.attempted.appPath && probe.stage == 1 && !probe.failSave && addresses.v4[0] != 0
                    ? ERROR_WRITE_FAULT : ERROR_SUCCESS;
            });
            SocksProxy::Addresses addresses;
            addresses.v4 = {10, 27, 28, 29};
            auto original = probe.attempted;
            if (probe.shared) {
                original.appPath += L".shared.exe";
                // Разный текст endpoint обозначает тот же нормализованный туннель.
                original.endpoint = L"socks5://" + original.endpoint;
                Check(store.SetSocksProxy(original, &addresses, error), "cannot seed shared failed-enable tunnel");
            } else if (probe.original) {
                Check(store.SetSocksProxy(original, &addresses, error), "cannot seed original failed-enable tunnel");
            }
            const HHOOK hook = SetWindowsHookExW(WH_CBT, SocksApplyFailureProbe::DismissError, nullptr, GetCurrentThreadId());
            Check(hook != nullptr, "cannot observe failed-enable error");
            const UINT_PTR timer = SetTimer(nullptr, 0, 20, SocksApplyFailureProbe::Inspect);
            Check(timer != 0, "cannot schedule failed-enable editor");
            const bool accepted = AppRulesEditor::Run(nullptr, GetModuleHandleW(nullptr), store,
                                                     probe.attempted.appPath, L"failed-enable.exe");
            KillTimer(nullptr, timer);
            if (probe.deadline) KillTimer(nullptr, probe.deadline);
            UnhookWindowsHookEx(hook);
            if (!probe.correct || !probe.completed)
                std::cerr << "SOCKS apply-failure scenario=" << scenario << ", stage=" << probe.stage <<
                    ", launches=" << probe.launches << ", reads=" << probe.reads << '\n';
            Check(!accepted && probe.correct && probe.completed && probe.errorShown && probe.StopIsCorrect() &&
                  probe.launches == (probe.shared || probe.original ? 0u : 1u) &&
                  probe.reads == (probe.original ? 3u : 1u),
                  "failed enabling left an unused tunnel or stopped a shared/original tunnel");
            Check(store.GetSocksProxy(probe.attempted.appPath).enabled == probe.original,
                  "failed enabling changed the final SOCKS setting");
            RuleDb persisted;
            std::vector<AppSocksSetting> settings;
            Check(persisted.OpenReadOnly(database, error) && persisted.LoadAppSocks(settings, error) &&
                  settings.size() == (probe.shared || probe.original ? 1u : 0u) &&
                  (settings.empty() || settings.front() == original),
                  "failed enabling changed persisted SOCKS settings");
        }
        SocksProxy::SetPrepareHooks(nullptr);
        SocksApplyFailureProbe::active = nullptr;
        if (probe.ready) CloseHandle(probe.ready);
        CloseHandle(probe.stop);
        DeleteFileW(database);
    }
}

struct SocksSignatureProbe {
    static inline SocksSignatureProbe* active = nullptr;
    HWND window = nullptr;
    UINT_PTR deadline = 0;
    std::wstring expectedMessage;
    bool invalidInput = false, inspected = false, completed = false, dismissedError = false, correct = true;
    unsigned launches = 0, reads = 0;

    static DWORD Launch(const AppSocksSetting&, HANDLE&) { ++active->launches; return ERROR_ACCESS_DENIED; }
    static DWORD Addresses(const std::wstring&, bool, SocksProxy::Addresses&) { ++active->reads; return ERROR_NOT_READY; }
    static BOOL CALLBACK InspectMessage(HWND child, LPARAM argument) {
        wchar_t text[1024]{};
        GetWindowTextW(child, text, static_cast<int>(std::size(text)));
        auto& found = *reinterpret_cast<bool*>(argument);
        found |= active->expectedMessage == text;
        return TRUE;
    }
    static LRESULT CALLBACK DismissError(int code, WPARAM wp, LPARAM lp) {
        if (code == HCBT_ACTIVATE) {
            auto& probe = *active;
            HWND popup = reinterpret_cast<HWND>(wp);
            wchar_t name[32]{};
            GetClassNameW(popup, name, static_cast<int>(std::size(name)));
            if (wcscmp(name, L"#32770") == 0 && GetWindow(popup, GW_OWNER) == probe.window) {
                bool found = false;
                EnumChildWindows(popup, InspectMessage, reinterpret_cast<LPARAM>(&found));
                probe.correct &= found && !IsWindowEnabled(GetDlgItem(probe.window, 416));
                probe.dismissedError = true;
                PostMessageW(popup, WM_COMMAND, IDCANCEL, 0);
            }
        }
        return CallNextHookEx(nullptr, code, wp, lp);
    }
    static void CALLBACK Timeout(HWND, UINT, UINT_PTR timer, DWORD) {
        KillTimer(nullptr, timer);
        active->correct = false;
        if (HWND popup = Ui::ModalWindow(); popup && popup != active->window)
            PostMessageW(popup, WM_COMMAND, IDOK, 0);
        PostMessageW(active->window, WM_COMMAND, IDCANCEL, 0);
    }
    static LRESULT CALLBACK Subclass(HWND window, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
        const LRESULT result = DefSubclassProc(window, message, wp, lp);
        if (message == WM_COMMAND && LOWORD(wp) == 421) {
            auto& probe = *active;
            probe.completed = true;
            probe.correct &= probe.dismissedError && probe.launches == 0 && probe.reads == 0 &&
                SendDlgItemMessageW(window, 416, BM_GETCHECK, 0, 0) == BST_UNCHECKED;
            for (int id : {IDOK, IDCANCEL, 412, 416, 417, 418, 419, 420})
                probe.correct &= IsWindowEnabled(GetDlgItem(window, id)) != FALSE;
            PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
        }
        return result;
    }
    static void CALLBACK Inspect(HWND, UINT, UINT_PTR timer, DWORD) {
        HWND window = Ui::ModalWindow();
        if (!window) return;
        KillTimer(nullptr, timer);
        auto& probe = *active;
        probe.window = window;
        probe.inspected = true;
        SetWindowSubclass(window, Subclass, 3, 0);
        if (probe.invalidInput) SetDlgItemTextW(window, 417, L"invalid endpoint");
        probe.deadline = SetTimer(nullptr, 0, 10000, Timeout);
        SendDlgItemMessageW(window, 416, BM_CLICK, 0, 0);
    }
};

std::wstring TrustedSocksSignatureFixture() {
    wchar_t system[MAX_PATH]{};
    Check(GetSystemDirectoryW(system, MAX_PATH), "cannot locate trusted signature fixture");
    return std::wstring(system) + L"\\cmd.exe";
}

void TestSocksProxyWintunSignature() {
    const std::wstring trustedPath = TrustedSocksSignatureFixture();
    const UiLang previousLanguage = CurrentUiLang();
    size_t languageCount = 0;
    const auto* languages = UiLangs(languageCount);
    for (size_t i = 0; i < languageCount; ++i) {
        SetUiLang(languages[i].lang);
        Check(LoadStringRes(IDS_SOCKS_WINTUN_SIGNATURE).find(L"localhost-root-ca.der") != std::wstring::npos,
              "Wintun certificate warning is missing from a translation");
    }
    SetUiLang(UiLang::Russian);
    Check(LoadStringRes(IDS_SOCKS_WINTUN_SIGNATURE) ==
          L"Установите localhost-root-ca.der в качестве корневого сертификата",
          "Russian Wintun certificate warning differs from the requested message");

    wchar_t directory[MAX_PATH]{}, unsignedFile[MAX_PATH]{}, damagedFile[MAX_PATH]{};
    Check(GetTempPathW(MAX_PATH, directory) && GetTempFileNameW(directory, L"fxu", 0, unsignedFile) &&
          GetTempFileNameW(directory, L"fxd", 0, damagedFile), "cannot create signature fixtures");
    // Проверяем настоящие подписи на копиях файлов, не меняя сертификаты Windows.
    Check(CopyFileW(trustedPath.c_str(), damagedFile, FALSE), "cannot copy signed signature fixture");
    HANDLE file = CreateFileW(damagedFile, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    LARGE_INTEGER offset{};
    offset.QuadPart = 512;
    BYTE value = 0;
    DWORD count = 0;
    Check(file != INVALID_HANDLE_VALUE && SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) &&
          ReadFile(file, &value, 1, &count, nullptr) && count == 1, "cannot read signed signature fixture");
    value ^= 0xff;
    Check(SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) &&
          WriteFile(file, &value, 1, &count, nullptr) && count == 1, "cannot damage signed signature fixture");
    CloseHandle(file);

    for (unsigned scenario = 0; scenario < 6; ++scenario) {
        SocksSignatureProbe probe;
        probe.invalidInput = scenario == 1 || scenario == 3 || scenario == 4;
        SetUiLang(scenario == 0 ? UiLang::Russian : UiLang::English);
        if (scenario == 0 || scenario == 4 || scenario == 5) {
            const DWORD error = scenario == 5 ? ERROR_DIRECTORY : ERROR_FILE_NOT_FOUND;
            probe.expectedMessage = LoadStringResFmt(IDS_SOCKS_ERROR_FMT, error, FormatWinError(error).c_str());
        } else {
            probe.expectedMessage = LoadStringRes(scenario == 3 ? IDS_SOCKS_INVALID : IDS_SOCKS_WINTUN_SIGNATURE);
        }
        AppRulesEditor::SetWintunSignatureTestPath(scenario == 0 || scenario == 4 ? std::wstring(unsignedFile) + L".missing" :
            scenario == 1 ? unsignedFile : scenario == 2 ? damagedFile : scenario == 5 ? directory : trustedPath);
        AppSocksSetting setting;
        setting.appPath = LR"(C:\SocksProxyTests\signature.exe)";
        setting.endpoint = L"FX-Socks-Signature-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                           std::to_wstring(scenario) + L".example:1080";
        std::wstring name;
        Check(SocksProxy::InterfaceName(setting, name), "cannot build signature fixture alias");
        const std::wstring completedName = L"Global\\WintunSocks.Completed." + name;
        HANDLE ready = scenario == 2 ? CreateEventW(nullptr, TRUE, TRUE, completedName.c_str()) : nullptr;
        HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, (L"Global\\WintunSocks.Stop." + name).c_str());
        Check(stop && (scenario != 2 || ready), "cannot create signature tunnel fixtures");
        SocksSignatureProbe::active = &probe;
        SocksProxy::PrepareHooks hooks{SocksSignatureProbe::Launch, SocksSignatureProbe::Addresses, 5};
        SocksProxy::SetPrepareHooks(&hooks);
        wchar_t database[MAX_PATH]{};
        Check(GetTempFileNameW(directory, L"fxb", 0, database), "cannot create signature test database");
        {
            RuleStore store;
            std::wstring error;
            const std::wstring preferred = L"Signature test missing interface";
            unsigned sourceCalls = 0, interfaceCalls = 0;
            store.SetAppInterfaceHandler([&](const auto&, uint64_t) { ++interfaceCalls; return true; }, [] { return true; });
            store.SetAppSourceHandler([&](const auto&, const auto&) { ++sourceCalls; return ERROR_SUCCESS; });
            Check(store.AttachDatabase(database, error) && store.SetSocksProxy(setting, nullptr, error) &&
                  store.SetPreferredInterface(setting.appPath, preferred, true), "cannot seed signature test settings");
            sourceCalls = interfaceCalls = 0;
            const HHOOK errorHook = SetWindowsHookExW(WH_CBT, SocksSignatureProbe::DismissError, nullptr, GetCurrentThreadId());
            Check(errorHook != nullptr, "cannot observe signature error dialog");
            const UINT_PTR timer = SetTimer(nullptr, 0, 20, SocksSignatureProbe::Inspect);
            Check(timer != 0, "cannot schedule signature editor test");
            const bool accepted = AppRulesEditor::Run(nullptr, GetModuleHandleW(nullptr), store, setting.appPath, L"signature.exe");
            UnhookWindowsHookEx(errorHook);
            KillTimer(nullptr, timer);
            if (probe.deadline) KillTimer(nullptr, probe.deadline);
            if (!probe.correct || !probe.completed)
                std::cerr << "SOCKS signature scenario=" << scenario << ", inspected=" << probe.inspected <<
                    ", completed=" << probe.completed << ", dismissedError=" << probe.dismissedError << '\n';
            Check(!accepted && probe.inspected && probe.completed && probe.correct && !sourceCalls && !interfaceCalls &&
                  store.GetSocksProxy(setting.appPath) == setting && store.GetPreferredInterface(setting.appPath) == preferred &&
                  store.GetBlockOtherInterfaces(setting.appPath), "signature failure modified policies or editor state");
            RuleDb persisted;
            std::vector<AppSocksSetting> saved;
            Check(persisted.OpenReadOnly(database, error) && persisted.LoadAppSocks(saved, error) &&
                  saved.size() == 1 && saved.front() == setting, "signature failure changed saved SOCKS settings");
        }
        if (!ready) {
            HANDLE unexpected = OpenEventW(SYNCHRONIZE, FALSE, completedName.c_str());
            if (unexpected) CloseHandle(unexpected);
            Check(!unexpected, "signature failure created a tunnel readiness event");
        } else {
            Check(WaitForSingleObject(ready, 0) == WAIT_OBJECT_0, "signature failure reset an existing tunnel");
            CloseHandle(ready);
        }
        Check(WaitForSingleObject(stop, 0) == WAIT_TIMEOUT, "signature failure stopped an existing tunnel");
        CloseHandle(stop);
        DeleteFileW(database);
        SocksProxy::SetPrepareHooks(nullptr);
        SocksSignatureProbe::active = nullptr;
    }
    DeleteFileW(unsignedFile);
    DeleteFileW(damagedFile);
    AppRulesEditor::SetWintunSignatureTestPath({});
    SetUiLang(previousLanguage);
}

void TestSocksProxyEditor() {
    AppRulesEditor::SetWintunSignatureTestPath(TrustedSocksSignatureFixture());
    for (bool blockSocks : {false, true}) for (unsigned scenario = 0; scenario < 3; ++scenario) {
        SocksEditorProbe probe;
        probe.blockSocks = blockSocks;
        probe.restoreEnabled = scenario == 1;
        probe.failPreparation = scenario == 2;
        probe.endpoint = L"FX-Socks-UI-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                         std::to_wstring(scenario) + L".Example:1080";
        const std::wstring path = LR"(C:\SocksProxyTests\editor.exe)";
        AppSocksSetting setting;
        setting.appPath = path;
        setting.endpoint = probe.endpoint;
        setting.username = L"test user";
        setting.password = L"test password";
        setting.ipv6 = true;
        setting.blockOtherInterfaces = blockSocks;
        std::wstring name;
        Check(SocksProxy::InterfaceName(setting, name), "cannot build UI proxy alias");
        probe.ready = CreateEventW(nullptr, TRUE, FALSE, (L"Global\\WintunSocks.Completed." + name).c_str());
        probe.stop = CreateEventW(nullptr, TRUE, FALSE, (L"Global\\WintunSocks.Stop." + name).c_str());
        Check(probe.ready && probe.stop, "cannot create UI SOCKS events");
        SocksProxy::PrepareHooks hooks{SocksEditorProbe::Launch, SocksEditorProbe::Addresses, 5000};
        SocksProxy::SetPrepareHooks(&hooks);
        SocksEditorProbe::active = &probe;
        {
            RuleStore store;
            probe.store = &store;
            store.SetAppInterfaceHandler([](const auto&, uint64_t) { return true; }, [] { return true; });
            store.SetAppSourceHandler([&](const auto&, const auto& addresses) {
                ++probe.sourceCalls;
                probe.Expect(addresses.v4[0] == (probe.sourceCalls != 2 ? 10 : 0) &&
                             addresses.v6[0] == (probe.sourceCalls != 2 ? 0xfd : 0));
                if (probe.window && probe.sourceCalls != 2) {
                    // Ожидание закончено, но настройка ещё сохраняется: блокировка остаётся.
                    probe.ExpectBusy();
                    SendMessageW(probe.window, WM_CLOSE, 0, 0);
                }
                return ERROR_SUCCESS;
            });
            std::wstring error;
            SocksProxy::Addresses addresses;
            addresses.v4 = {10, 24, 25, 26};
            addresses.v6[0] = 0xfd;
            setting.enabled = probe.restoreEnabled;
            Check(store.SetSocksProxy(setting, setting.enabled ? &addresses : nullptr, error),
                  "cannot seed SOCKS editor settings");
            probe.sourceCalls = 0;
            Rule rule;
            rule.scope = RuleScope::App;
            rule.appPath = path;
            rule.conds = CondNone;
            rule.action = RuleAction::Allow;
            rule.name = L"SOCKS editor fixture";
            store.Add(rule);
            rule.name += L" 2";
            store.Add(rule);
            const UINT_PTR timer = SetTimer(nullptr, 0, 20, SocksEditorProbe::Inspect);
            Check(timer != 0, "cannot schedule SOCKS editor test");
            const bool accepted = AppRulesEditor::Run(nullptr, GetModuleHandleW(nullptr), store, path, L"editor.exe");
            KillTimer(nullptr, timer);
            if (probe.deadline) KillTimer(nullptr, probe.deadline);
            if (probe.errorTimer) KillTimer(nullptr, probe.errorTimer);
            const auto saved = store.GetSocksProxy(path);
            if (!probe.correct || !probe.completed || accepted != (scenario == 0))
                std::cerr << "SOCKS editor scenario=" << scenario << ", firstFailureLine=" << probe.firstFailureLine
                          << ", inspected=" << probe.inspected << ", completed=" << probe.completed
                          << ", sourceCalls=" << probe.sourceCalls << ", dismissedError=" << probe.dismissedError
                          << ", accepted=" << accepted << '\n';
            Check(accepted == (scenario == 0) && probe.inspected && probe.completed && probe.correct &&
                  saved.enabled == probe.restoreEnabled && saved.ipv6 && saved.endpoint == probe.endpoint &&
                  saved.blockOtherInterfaces == (scenario == 0 ? !blockSocks : blockSocks) &&
                  saved.username == L"test user" && saved.password == L"test password" && store.Count() == 2,
                  "SOCKS editor busy locks, close guard, completion unlock or persistence failed");
        }
        SocksEditorProbe::active = nullptr;
        SocksProxy::SetPrepareHooks(nullptr);
        CloseHandle(probe.stop);
        CloseHandle(probe.ready);
    }
    TestSocksProxyEditorRollback();
    TestSocksProxyEditorApplyFailures();
    AppRulesEditor::SetWintunSignatureTestPath({});
}
} // namespace
