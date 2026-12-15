// Проверяет очередь автоправил вместе с настоящими Ingest и RuleStore без драйвера.
#include "../main.cpp"
#include "package_test_path.h"
#include "ingest_work_probe.h"
#include "preset_catalog_probe.h"
#include "rule_generator_probe.h"
#include "template_editor_tests.h"

#include <cstdlib>
#include <iostream>
#include <thread>
#include <tuple>
#include <winioctl.h>
#include <winsqlite/winsqlite3.h>

namespace {
DriverVerdictSession testSession;
std::vector<std::pair<uint64_t, pmkext::Verdict>> verdicts;

void CheckAuto(bool value, const char* message) {
    if (!value) {
        std::cerr << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}
}

DriverVerdictRequest test_register_driver_verdict_request(uint64_t id) {
    return testSession.Receive(id);
}

bool test_process_verdict(DriverVerdictRequest request, pmkext::Verdict verdict) {
    uint64_t id = 0;
    if (!testSession.Consume(request, id)) return false;
    verdicts.emplace_back(id, verdict);
    return true;
}

DWORD test_clear_driver_cache() { return ERROR_SUCCESS; }
DWORD test_clear_ndis_driver_cache() { return ERROR_SUCCESS; }
DriverVerdictRequest test_firewallxndisfilter_register_request(uint64_t) { return {}; }
bool test_firewallxndisfilter_process_verdict(DriverVerdictRequest,
                                             firewallxndisfilter::Client::Verdict) { return false; }

struct IngestTestAccess {
    static AskRequestId ParkIgmp(Ingest& ingest, uint64_t id, const wchar_t* remote,
                                 DWORD pid = 0, Proto proto = ProtoFromNumber(2),
                                 Dir dir = Dir::Out, bool ambiguous = false,
                                 const wchar_t* localAddress = L"127.0.0.1") {
        Ingest::PendingGroup group;
        group.flow.pid = pid;
        group.flow.dir = dir;
        group.flow.ownerAmbiguous = ambiguous;
        IpAddr local, destination;
        CheckAuto(ParseIpAddr(localAddress, local) && ParseIpAddr(remote, destination),
                  "invalid test address");
        group.flow.key = MakeFlowKey(proto, local, destination, 0, 0);
        group.flow.app = std::make_shared<const ProcessPathInfo>(L"", nullptr);
        group.keyHash = AskHash(L"", pid, group.flow.key, dir, -1, -1, ambiguous);
        group.driverSession = testSession.active();
        group.requests.emplace_back(testSession.Receive(id));
        group.requests.back().payloadLayer = 3;
        std::lock_guard<std::mutex> lock(ingest.mtx_);
        ++ingest.calls_;
        ++ingest.waiting_;
        const auto inserted = ingest.AddPendingLocked(std::move(group));
        return { testSession.active(), inserted->first };
    }

    static AskRequestId Park(Ingest& ingest, const std::wstring& path, uint64_t id,
                             uint16_t localPort, DWORD pid = 0, uint16_t remotePort = 443,
                             Proto proto = Proto::Tcp, const wchar_t* localAddress = L"192.0.2.1",
                             const wchar_t* remoteAddress = L"198.51.100.1") {
        Ingest::PendingGroup group;
        group.flow.pid = pid ? pid : GetCurrentProcessId();
        group.flow.dir = Dir::Out;
        IpAddr local, remote;
        CheckAuto(ParseIpAddr(localAddress, local) && ParseIpAddr(remoteAddress, remote),
                  "invalid test address");
        group.flow.key = MakeFlowKey(proto, local, remote, localPort, remotePort);
        group.flow.app = std::make_shared<const ProcessPathInfo>(path,
            ProcessImagePathRef(group.flow.pid)->process);
        group.keyHash = AskHash(path, group.flow.pid, group.flow.key, group.flow.dir);
        group.driverSession = testSession.active();
        group.requests.emplace_back(testSession.Receive(id));
        group.requests.back().payloadLayer = 3;
        group.requests.back().tcpFlags = 0x010;
        std::lock_guard<std::mutex> lock(ingest.mtx_);
        ++ingest.calls_;
        ++ingest.waiting_;
        const auto inserted = ingest.AddPendingLocked(std::move(group));
        return { testSession.active(), inserted->first };
    }
};

namespace {

struct TempDirectory {
    std::wstring path;
    TempDirectory() {
        wchar_t directory[MAX_PATH]{}, name[MAX_PATH]{};
        CheckAuto(GetTempPathW(MAX_PATH, directory) && GetTempFileNameW(directory, L"fxa", 0, name),
                  "cannot create temporary directory");
        CheckAuto(DeleteFileW(name) && CreateDirectoryW(name, nullptr), "cannot create temporary directory");
        path = name;
    }
    ~TempDirectory() {
        for (const wchar_t* name : { L"chrome.exe", L"msedge.exe", L"curl.exe", L"unknown.exe",
                                     L"devenv.exe", L"winget.exe", L"wget.exe", L"pwsh.exe",
                                     L"powershell.exe", L"python.exe", L"python3.exe", L"perl.exe",
                                     L"FeedbackHub.exe", L"MSPUB.EXE", L"POWERPNT.EXE", L"WINWORD.EXE",
                                     L"BackgroundDownload.exe", L"Blend.exe", L"PerfWatson2.exe",
                                     L"iTunes.exe", L"Wireshark.exe", L"SIHClient.exe", L"taskhostw.exe",
                                     L"git-remote-https.exe", L"steamservice.exe", L"SearchHost.exe",
                                     L"SoftLandingTask.exe", L"Y.Music.exe", L"MoUsoCoreWorker.exe",
                                     L"XboxPcApp.exe", L"XboxPcAppFT.exe", L"Telegram.exe",
                                     L"Time.exe", L"PAD.Console.Host.exe", L"msedgewebview2.exe",
                                     L"CopilotApp.exe", L"explorer.exe", L"MpCmdRun.exe",
                                     L"Discord.exe", L"obs64.exe", L"OneDrive.exe",
                                     L"OneDrive.Sync.Service.exe", L"OneDriveUpdaterService.exe",
                                     L"msiexec.exe", L"YandexDisk4.exe",
                                     L"AnyDesk.exe", L"RustDesk.exe", L"TeamViewer.exe", L"TeamViewer_Service.exe",
                                     L"AppHostRegistrationVerifier.exe", L"backgroundTaskHost.exe",
                                     L"HxOutlook.exe", L"WWAHost.exe", L"Photos.exe", L"wslservice.exe", L"settings.db",
                                     L"settings.db-wal", L"settings.db-shm", L"generation.db",
                                     L"generation.db-wal", L"generation.db-shm" })
            DeleteFileW((path + L"\\" + name).c_str());
        RemoveDirectoryW(path.c_str());
    }
    std::wstring File(const wchar_t* name) const { return path + L"\\" + name; }
};

struct TemplateErrorDialog {
    std::wstring text, title;
    unsigned shown = 0;
    HHOOK hook = nullptr;
    static inline TemplateErrorDialog* active = nullptr;

    TemplateErrorDialog() {
        active = this;
        hook = SetWindowsHookExW(WH_CBT, Activate, nullptr, GetCurrentThreadId());
        CheckAuto(hook != nullptr, "cannot capture template error dialog");
    }
    ~TemplateErrorDialog() { UnhookWindowsHookEx(hook); active = nullptr; }

    static std::wstring WindowText(HWND window) {
        std::wstring value(static_cast<size_t>(GetWindowTextLengthW(window)) + 1, L'\0');
        value.resize(GetWindowTextW(window, value.data(), static_cast<int>(value.size())));
        return value;
    }
    static BOOL CALLBACK ReadText(HWND window, LPARAM) {
        wchar_t name[32]{};
        GetClassNameW(window, name, static_cast<int>(std::size(name)));
        if (_wcsicmp(name, L"Static") == 0) active->text += WindowText(window);
        return TRUE;
    }
    static LRESULT CALLBACK Activate(int code, WPARAM wp, LPARAM lp) {
        if (code == HCBT_ACTIVATE) {
            const HWND window = reinterpret_cast<HWND>(wp);
            wchar_t name[32]{};
            GetClassNameW(window, name, static_cast<int>(std::size(name)));
            if (wcscmp(name, L"#32770") == 0) {
                ++active->shown;
                active->title = WindowText(window);
                EnumChildWindows(window, ReadText, 0);
                // Закрываем сообщение событием, без опроса и участия пользователя.
                PostMessageW(window, WM_CLOSE, 0, 0);
            }
        }
        return CallNextHookEx(nullptr, code, wp, lp);
    }
};

struct AppStorageTestAccess {
    static void TemplateLoadFailures(const std::wstring& directory, const std::wstring& file) {
        App app;
        app.inst_ = GetModuleHandleW(nullptr);
        const HWND window = CreateWindowExW(0, L"STATIC", L"Template error test", 0,
            0, 0, 0, 0, HWND_MESSAGE, nullptr, app.inst_, nullptr);
        CheckAuto(window != nullptr, "cannot create template failure notification window");
        app.hwnd_ = window;
        PresetCatalogProbe::defaultDirectory = &directory;
        static unsigned transportStarts = 0;
        transportStarts = 0;
        IngestWorkProbe::beforeTransportStart = [] { ++transportStarts; };
        const auto catalog = PresetCatalogProbe::Inspect();

        portmaster_start(window, kMsgDriverStartFailed, nullptr, &app.templateErrorFile_);
        MSG message{};
        CheckAuto(transportStarts == 0 && !portmaster_get_driver() &&
                  portmaster_last_error() == ERROR_BAD_FORMAT &&
                  app.templateErrorFile_ == file &&
                  PeekMessageW(&message, window, kMsgDriverStartFailed, kMsgDriverStartFailed, PM_REMOVE) &&
                  message.wParam == ERROR_BAD_FORMAT && !catalog.lifetime.expired(),
                  "template failure lost its context, replaced the catalog or reached transport startup");
        {
            TemplateErrorDialog dialog;
            app.WndProc(window, message.message, message.wParam, message.lParam);
            const auto expected = LoadStringResFmt(IDS_TEMPLATE_LOAD_ERROR_FMT, file.c_str(),
                static_cast<unsigned>(ERROR_BAD_FORMAT), FormatWinError(ERROR_BAD_FORMAT).c_str());
            if (dialog.shown != 1 || dialog.title != LoadStringRes(IDS_ERROR_TITLE) || dialog.text != expected)
                std::cerr << "Template dialog count=" << dialog.shown << ", title=" << WideToUtf8(dialog.title)
                          << "\nactual=[" << WideToUtf8(dialog.text) << "]\nexpected=[" << WideToUtf8(expected) << "]\n";
            CheckAuto(dialog.shown == 1 && dialog.title == LoadStringRes(IDS_ERROR_TITLE) &&
                      dialog.text == expected,
                      "startup template error showed driver instructions or lost the INI filename");
        }
        const UiLang previous = CurrentUiLang();
        {
            TemplateErrorDialog dialog;
            app.ApplyUiLang(previous == UiLang::English ? UiLang::Russian : UiLang::English);
            CheckAuto(CurrentUiLang() == previous && !catalog.lifetime.expired() &&
                      dialog.shown == 1 && dialog.title == LoadStringRes(IDS_ERROR_TITLE) &&
                      dialog.text == LoadStringResFmt(IDS_TEMPLATE_LOAD_ERROR_FMT, file.c_str(),
                          static_cast<unsigned>(ERROR_BAD_FORMAT), FormatWinError(ERROR_BAD_FORMAT).c_str()),
                      "language reload changed the catalog/language or lost the failing INI filename");
        }
        // После исправления файла предыдущая причина не должна стать ошибкой драйвера.
        CheckAuto(DeleteFileW(file.c_str()), "cannot remove invalid startup template");
        portmaster_start(window, kMsgDriverStartFailed, nullptr, &app.templateErrorFile_);
        CheckAuto(transportStarts == 1 && app.templateErrorFile_.empty() &&
                  !PeekMessageW(&message, window, kMsgDriverStartFailed, kMsgDriverStartFailed, PM_REMOVE),
                  "successful template reload kept a stale template error");
        IngestWorkProbe::beforeTransportStart = nullptr;
        PresetCatalogProbe::defaultDirectory = nullptr;
        app.hwnd_ = nullptr;
        DestroyWindow(window);
    }

    struct Fixture {
        App app;
        Fixture() {
            verdicts.clear();
            Ingest::Instance().Attach(&app.rules_, nullptr);
            Ingest::Instance().BeginDriverSession(testSession.Begin());
        }
        ~Fixture() {
            Ingest::Instance().EndDriverSession(testSession.End());
            Ingest::Instance().Detach();
        }
    };

    static void ParkDuringHandoff() {
        IngestWorkProbe::onConnectionsPaused = nullptr;
        IngestTestAccess::Park(Ingest::Instance(), L"C:\\Apps\\late-service-control.exe", 92, 40092);
    }

    static void ServiceControlsWaitForQuestions() {
        for (auto operation : {App::PendingOperation::ServiceStart,
                               App::PendingOperation::ServiceStop,
                               App::PendingOperation::ServiceRemove}) {
            Fixture f;
            f.app.askBusy_ = true; // проверяем обязательства без настоящего окна Ask
            CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false),
                      "cannot disable automatic rules for the service control test");
            const auto id = IngestTestAccess::Park(Ingest::Instance(),
                L"C:\\Apps\\service-control.exe", 91, 40091);
            if (operation == App::PendingOperation::ServiceRemove) {
                // Подтверждение удаления уже получено; SCM ещё не вызывался.
                f.app.pendingOperation_ = operation;
                f.app.DoServiceRemove();
            } else {
                f.app.DoServiceRun(operation == App::PendingOperation::ServiceStart);
            }
            CheckAuto(f.app.pendingOperation_ == operation && Ingest::Instance().IsPending(id) &&
                      Ingest::Instance().waiting() == 1 && verdicts.empty() && f.app.queue_.ready(),
                      "service control cleared a question or stopped before the user's answer");
            CheckAuto(Ingest::Instance().AnswerOnce(id, RuleAction::Block) &&
                      f.app.PrepareTransportStop() && !Ingest::Instance().waiting() && verdicts.size() == 1,
                      "answered service control did not become ready to stop transport");
            f.app.pendingOperation_ = App::PendingOperation::None;
            portmaster_resume_connections();
        }

        Fixture f;
        f.app.askBusy_ = true;
        IngestWorkProbe::onConnectionsPaused = ParkDuringHandoff;
        f.app.DoServiceRun(false);
        IngestWorkProbe::onConnectionsPaused = nullptr;
        CheckAuto(f.app.pendingOperation_ == App::PendingOperation::ServiceStop &&
                  Ingest::Instance().waiting() == 1 && verdicts.empty() && f.app.queue_.ready(),
                  "service control lost a request arriving during handoff");
        f.app.pendingOperation_ = App::PendingOperation::None;
        portmaster_resume_connections();
    }

    struct BlockedCheck {
        HANDLE gate;
        std::shared_ptr<AutoSignatureCheck> check;
    };

    static DWORD WINAPI RunBlocked(void* raw) {
        std::unique_ptr<BlockedCheck> context(static_cast<BlockedCheck*>(raw));
        if (WaitForSingleObject(context->gate, 30000) != WAIT_OBJECT_0) return 1;
        return AutoSignatureCheck::Run(new std::shared_ptr<AutoSignatureCheck>(context->check));
    }

    static void StartBlocked(App& app, const std::wstring& path, HANDLE gate) {
        app.autoRules_.autoSignature_ = std::make_shared<AutoSignatureCheck>();
        app.autoRules_.autoSignature_->path = path;
        app.autoRules_.autoSignature_->rulePath = path;
        auto* context = new BlockedCheck{gate, app.autoRules_.autoSignature_};
        app.autoRules_.autoSignatureThread_ = CreateThread(nullptr, 0, &RunBlocked, context, 0, nullptr);
        if (!app.autoRules_.autoSignatureThread_) delete context;
        CheckAuto(app.autoRules_.autoSignatureThread_ != nullptr, "cannot start blocked signature check");
    }

    static void Complete(App& app) {
        while (!app.autoRules_.autoRequests_.empty()) {
            if (app.autoRules_.autoSignatureThread_)
                CheckAuto(WaitForSingleObject(app.autoRules_.autoSignatureThread_, 30000) == WAIT_OBJECT_0,
                          "signature check timed out");
            app.ProcessAutoRules();
        }
    }

    static void IgmpAutomatic() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto first = IngestTestAccess::ParkIgmp(Ingest::Instance(), 31, L"224.0.0.22");
        const auto second = IngestTestAccess::ParkIgmp(Ingest::Instance(), 32, L"239.255.255.250");
        const auto otherPid = IngestTestAccess::ParkIgmp(Ingest::Instance(), 33, L"224.0.0.22", 4);
        const auto incoming = IngestTestAccess::ParkIgmp(Ingest::Instance(), 34, L"224.0.0.22", 0,
                                                        ProtoFromNumber(2), Dir::In);
        const auto unicast = IngestTestAccess::ParkIgmp(Ingest::Instance(), 35, L"192.0.2.10");
        const auto otherProto = IngestTestAccess::ParkIgmp(Ingest::Instance(), 36, L"224.0.0.22", 0,
                                                          Proto::Udp);
        f.app.DrainIngest();
        CheckAuto(!Ingest::Instance().IsPending(first) && !Ingest::Instance().IsPending(second) &&
                  Ingest::Instance().IsPending(otherPid) && Ingest::Instance().IsPending(incoming) &&
                  Ingest::Instance().IsPending(unicast) && Ingest::Instance().IsPending(otherProto) &&
                  verdicts.size() == 2 &&
                  std::all_of(verdicts.begin(), verdicts.end(), [](const auto& verdict) {
                      return verdict.second == pmkext::Verdict::PermanentAccept;
                  }), "IGMP automatic rule answered an unrelated request or missed multicast");
        const auto rules = f.app.rules_.PostApps();
        CheckAuto(rules.size() == 1 && rules.front().action == RuleAction::Allow &&
                  rules.front().proto == ProtoFromNumber(2) && rules.front().dir == Dir::Out &&
                  rules.front().conds == (CondProto | CondDirection | CondRemoteAddr | CondPidZero) &&
                  rules.front().remoteAddrs.size() == 1 && rules.front().remoteAddrs.front().prefix == 4 &&
                  f.app.queue_.size() == 4 && !f.app.autoRules_.autoSignature_ && f.app.autoRules_.autoRequests_.empty(),
                  "IGMP automatic rule was not restricted or started signature verification");
    }

    static void IgmpInboundAutomatic() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto outgoing = IngestTestAccess::ParkIgmp(Ingest::Instance(), 81, L"224.0.0.22");
        f.app.DrainIngest();
        CheckAuto(!Ingest::Instance().IsPending(outgoing) && f.app.rules_.PostApps().size() == 1,
                  "existing outgoing IGMP preset was not created");
        const auto first = IngestTestAccess::ParkIgmp(Ingest::Instance(), 82, L"192.168.0.1", 0,
            ProtoFromNumber(2), Dir::In, false, L"224.0.0.1");
        const auto second = IngestTestAccess::ParkIgmp(Ingest::Instance(), 83, L"203.0.113.12", 0,
            ProtoFromNumber(2), Dir::In, false, L"239.255.255.255");
        const auto otherPid = IngestTestAccess::ParkIgmp(Ingest::Instance(), 84, L"192.168.0.1", 4,
            ProtoFromNumber(2), Dir::In, false, L"224.0.0.1");
        const auto unicast = IngestTestAccess::ParkIgmp(Ingest::Instance(), 85, L"224.0.0.22", 0,
            ProtoFromNumber(2), Dir::In, false, L"192.0.2.1");
        const auto otherProto = IngestTestAccess::ParkIgmp(Ingest::Instance(), 86, L"192.168.0.1", 0,
            Proto::Udp, Dir::In, false, L"224.0.0.1");
        f.app.DrainIngest();
        CheckAuto(!Ingest::Instance().IsPending(first) && !Ingest::Instance().IsPending(second) &&
                  Ingest::Instance().IsPending(otherPid) && Ingest::Instance().IsPending(unicast) &&
                  Ingest::Instance().IsPending(otherProto) && verdicts.size() == 3 &&
                  std::all_of(verdicts.begin(), verdicts.end(), [](const auto& verdict) {
                      return verdict.second == pmkext::Verdict::PermanentAccept;
                  }), "incoming IGMP automatic rule answered an unrelated request or missed multicast");
        const auto rules = f.app.rules_.PostApps();
        CheckAuto(rules.size() == 2 && rules.front().dir == Dir::Out &&
                  rules.front().conds == (CondProto | CondDirection | CondRemoteAddr | CondPidZero) &&
                  rules.back().action == RuleAction::Allow &&
                  rules.back().proto == ProtoFromNumber(2) && rules.back().dir == Dir::In &&
                  rules.back().conds == (CondProto | CondDirection | CondLocalAddr | CondPidZero) &&
                  rules.back().localAddrs.size() == 1 && rules.back().localAddrs.front().prefix == 4 &&
                  rules.back().remoteAddrs.empty() && f.app.queue_.size() == 3 &&
                  !f.app.autoRules_.autoSignature_ && f.app.autoRules_.autoRequests_.empty(),
                  "incoming IGMP automatic rule changed the outgoing rule or lost restrictions");
    }

    static void IgmpUnknownDirection() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::ParkIgmp(Ingest::Instance(), 87, L"192.168.0.1", 0,
            ProtoFromNumber(2), Dir::Unknown, false, L"224.0.0.1");
        f.app.DrainIngest();
        CheckAuto(Ingest::Instance().IsPending(id) && f.app.queue_.contains(id) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "unknown IGMP direction created an automatic rule");
    }

    static void IgmpInboundSetting() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
        const auto id = IngestTestAccess::ParkIgmp(Ingest::Instance(), 88, L"192.168.0.1", 0,
            ProtoFromNumber(2), Dir::In, false, L"224.0.0.1");
        f.app.DrainIngest();
        CheckAuto(f.app.queue_.contains(id) && Ingest::Instance().IsPending(id) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "disabled automatic rules created incoming IGMP rule");
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        Ingest::Instance().Republish();
        f.app.DrainIngest();
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.queue_.empty() &&
                  f.app.rules_.PostApps().size() == 1 &&
                  f.app.rules_.PostApps().front().dir == Dir::In && verdicts.size() == 1,
                  "enabling automatic rules did not resolve incoming IGMP request");
    }

    static void IgmpInboundDisabledWhileQueued() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        f.app.askBusy_ = true;
        const auto id = IngestTestAccess::ParkIgmp(Ingest::Instance(), 89, L"192.168.0.1", 0,
            ProtoFromNumber(2), Dir::In, false, L"224.0.0.1");
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoRequests_.size() == 1 && Ingest::Instance().IsPending(id),
                  "incoming IGMP request was not queued while UI was busy");
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
        f.app.askBusy_ = false;
        f.app.ProcessAutoRules();
        CheckAuto(Ingest::Instance().IsPending(id) && f.app.queue_.contains(id) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "disabled automatic rules still created incoming IGMP rule");
    }

    static void IgmpInboundManualIsolation() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        f.app.askBusy_ = true;
        const auto first = IngestTestAccess::ParkIgmp(Ingest::Instance(), 90, L"192.168.0.1", 0,
            ProtoFromNumber(2), Dir::In, false, L"224.0.0.1");
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoRequests_.size() == 1, "incoming IGMP request was not queued");
        f.app.autoRules_.autoRequests_.front().deadline = GetTickCount64() - 1;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.contains(first), "expired incoming IGMP request was not returned to user");
        f.app.askBusy_ = false;
        const auto second = IngestTestAccess::ParkIgmp(Ingest::Instance(), 91, L"203.0.113.12", 0,
            ProtoFromNumber(2), Dir::In, false, L"224.0.0.251");
        f.app.DrainIngest();
        CheckAuto(Ingest::Instance().IsPending(first) && Ingest::Instance().IsPending(second) &&
                  f.app.queue_.contains(first) && f.app.queue_.contains(second) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "incoming IGMP automatic rule answered a manual request");
    }

    static void IgmpAmbiguousOwner() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::ParkIgmp(Ingest::Instance(), 37, L"224.0.0.22", 0,
                                                   ProtoFromNumber(2), Dir::Out, true);
        const auto incoming = IngestTestAccess::ParkIgmp(Ingest::Instance(), 92, L"192.168.0.1", 0,
            ProtoFromNumber(2), Dir::In, true, L"224.0.0.1");
        f.app.DrainIngest();
        CheckAuto(f.app.rules_.Count() == 0, "ambiguous IGMP request created an automatic rule");
        // Неоднозначный владелец без подходящего правила получает Drop, а не Ask.
        CheckAuto(!Ingest::Instance().IsPending(id) && !Ingest::Instance().IsPending(incoming) &&
                  !Ingest::Instance().waiting() && f.app.queue_.empty() &&
                  f.app.autoRules_.autoRequests_.empty() && !f.app.autoRules_.autoSignature_,
                  "ambiguous IGMP request remained pending or entered automatic rule processing");
        CheckAuto(verdicts.size() == 2 &&
                  std::count(verdicts.begin(), verdicts.end(),
                             std::pair{uint64_t{37}, pmkext::Verdict::Drop}) == 1 &&
                  std::count(verdicts.begin(), verdicts.end(),
                             std::pair{uint64_t{92}, pmkext::Verdict::Drop}) == 1,
                  "ambiguous IGMP requests did not each receive exactly one Drop verdict");
    }

    static void IgmpDriverCallbacks() {
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        for (Dir direction : {Dir::Out, Dir::In}) {
            Fixture f;
            FlowStore::Instance().Reset();
            IpAddr local, remote;
            CheckAuto(ParseIpAddr(direction == Dir::Out ? L"192.0.2.1" : L"224.0.0.1", local) &&
                      ParseIpAddr(direction == Dir::Out ? L"224.0.0.22" : L"192.168.0.1", remote),
                      "invalid IGMP callback address");
            // Проверяем настоящий путь callback без ручной подстановки pending и владельца.
            pmkext::ConnectionFixedV4 event{};
            event.external_connection_id = direction == Dir::Out ? 101 : 102;
            event.direction = direction == Dir::In ? 1 : 0;
            event.protocol = 2;
            event.payload_layer = 3;
            std::memcpy(event.local_ip, local.b, sizeof(event.local_ip));
            std::memcpy(event.remote_ip, remote.b, sizeof(event.remote_ip));
            on_connection_v4(&event, nullptr, 0);
            CheckAuto(Ingest::Instance().waiting() == 1 && verdicts.empty() &&
                      f.app.rules_.Count() == 0,
                      "IGMP callback did not wait for automatic rule processing");
            f.app.DrainIngest();
            CheckAuto(!Ingest::Instance().waiting() && f.app.queue_.empty() &&
                      f.app.autoRules_.autoRequests_.empty() && !f.app.autoRules_.autoSignature_ &&
                      verdicts.size() == 1 && verdicts.front() ==
                          std::pair{event.external_connection_id, pmkext::Verdict::PermanentAccept},
                      "IGMP callback was not resolved exactly once by an automatic rule");
            const auto rules = f.app.rules_.PostApps();
            const bool outgoing = direction == Dir::Out;
            CheckAuto(f.app.rules_.Count() == 1 && rules.size() == 1 &&
                      rules.front().action == RuleAction::Allow &&
                      rules.front().proto == ProtoFromNumber(2) && rules.front().dir == direction &&
                      rules.front().conds == (CondProto | CondDirection | CondPidZero |
                          (outgoing ? CondRemoteAddr : CondLocalAddr)) &&
                      (outgoing ? rules.front().localAddrs : rules.front().remoteAddrs).empty() &&
                      (outgoing ? rules.front().remoteAddrs : rules.front().localAddrs).size() == 1 &&
                      (outgoing ? rules.front().remoteAddrs : rules.front().localAddrs).front().prefix == 4,
                      "IGMP callback created an unrestricted rule or used the wrong direction");
            event.external_connection_id += 100;
            on_connection_v4(&event, nullptr, 0);
            CheckAuto(!Ingest::Instance().waiting() && f.app.rules_.Count() == 1 &&
                      verdicts.size() == 2 && verdicts.back() ==
                          std::pair{event.external_connection_id, pmkext::Verdict::PermanentAccept},
                      "subsequent IGMP callback did not reuse the automatic rule");
        }
        FlowStore::Instance().Reset();
    }

    static void IgmpSetting() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
        const auto id = IngestTestAccess::ParkIgmp(Ingest::Instance(), 38, L"224.0.0.22");
        f.app.DrainIngest();
        CheckAuto(f.app.queue_.contains(id) && Ingest::Instance().IsPending(id) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(), "disabled IGMP created a rule");
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        Ingest::Instance().Republish();
        f.app.DrainIngest();
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.queue_.empty() &&
                  f.app.rules_.PostApps().size() == 1 && verdicts.size() == 1,
                  "enabling automatic rules did not resolve the existing IGMP request");
    }

    static void IgmpDisabledWhileQueued() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        f.app.askBusy_ = true;
        const auto id = IngestTestAccess::ParkIgmp(Ingest::Instance(), 41, L"224.0.0.22");
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoRequests_.size() == 1 && Ingest::Instance().IsPending(id),
                  "IGMP request was not queued while the UI was busy");
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
        f.app.askBusy_ = false;
        f.app.ProcessAutoRules();
        CheckAuto(Ingest::Instance().IsPending(id) && f.app.queue_.contains(id) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "disabled automatic rules still created an IGMP rule");
    }

    static void IgmpOldSession() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        f.app.askBusy_ = true;
        const auto id = IngestTestAccess::ParkIgmp(Ingest::Instance(), 42, L"224.0.0.22");
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoRequests_.size() == 1, "IGMP request was not queued");
        Ingest::Instance().EndDriverSession(testSession.End());
        Ingest::Instance().BeginDriverSession(testSession.Begin());
        f.app.askBusy_ = false;
        f.app.ProcessAutoRules();
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.autoRules_.autoRequests_.empty() &&
                  f.app.queue_.empty() && f.app.rules_.Count() == 0 && verdicts.empty(),
                  "stale IGMP request created an automatic rule");
    }

    static void IgmpManualIsolation() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        f.app.askBusy_ = true;
        const auto first = IngestTestAccess::ParkIgmp(Ingest::Instance(), 43, L"224.0.0.22");
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoRequests_.size() == 1, "IGMP request was not queued");
        f.app.autoRules_.autoRequests_.front().deadline = GetTickCount64() - 1;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.contains(first), "expired IGMP request was not returned for manual handling");
        f.app.askBusy_ = false;
        const auto second = IngestTestAccess::ParkIgmp(Ingest::Instance(), 44, L"224.0.0.251");
        f.app.DrainIngest();
        CheckAuto(Ingest::Instance().IsPending(first) && Ingest::Instance().IsPending(second) &&
                  f.app.queue_.contains(first) && f.app.queue_.contains(second) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "automatic IGMP rule answered a request returned for manual handling");
    }

    static void IgmpUnrelatedManualRequest() {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        f.app.askBusy_ = true;
        const auto manual = IngestTestAccess::ParkIgmp(Ingest::Instance(), 45, L"192.0.2.10");
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoRequests_.size() == 1, "pathless request was not queued");
        f.app.autoRules_.autoRequests_.front().deadline = GetTickCount64() - 1;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.contains(manual), "expired request was not returned for manual handling");
        f.app.askBusy_ = false;
        const auto igmp = IngestTestAccess::ParkIgmp(Ingest::Instance(), 46, L"224.0.0.22");
        f.app.DrainIngest();
        CheckAuto(Ingest::Instance().IsPending(manual) && f.app.queue_.contains(manual) &&
                  !Ingest::Instance().IsPending(igmp) && f.app.rules_.PostApps().size() == 1 &&
                  verdicts.size() == 1 && verdicts.front().first == 46,
                  "unrelated manual request prevented automatic IGMP rule");
    }

    static void IgmpDuringSignatureCheck(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CheckAuto(gate != nullptr, "cannot create signature gate");
        StartBlocked(f.app, signedPath, gate);
        const auto first = IngestTestAccess::Park(Ingest::Instance(), signedPath, 39, 40039);
        const auto igmp = IngestTestAccess::ParkIgmp(Ingest::Instance(), 40, L"224.0.0.22");
        f.app.DrainIngest();
        CheckAuto(Ingest::Instance().IsPending(igmp) && Ingest::Instance().IsPending(first) &&
                  f.app.rules_.PostApps().empty() && verdicts.empty(),
                  "IGMP request bypassed an active signature check");
        SetEvent(gate);
        CheckAuto(WaitForSingleObject(f.app.autoRules_.autoSignatureThread_, 30000) == WAIT_OBJECT_0,
                  "blocked signature check did not finish");
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(first) && !Ingest::Instance().IsPending(igmp) &&
                  f.app.rules_.PostApps().size() == 1 && verdicts.size() == 2,
                  "IGMP automatic rule did not resume after signature verification");
        CloseHandle(gate);
    }

    static void UserPushService() {
        const std::wstring path = SystemDirFile(L"svchost.exe");
        ServiceInfo::Version(true);
        DWORD pid = 0;
        for (const ServiceEntry& service : ServiceInfo::All(true)) {
            if (!service.running() || !service.pid ||
                !ServiceNameMatches(L"WpnUserService_*", service.name)) continue;
            const auto processPath = ProcessImagePathRef(service.pid);
            const auto hosted = ServiceInfo::ServicesOfPid(service.pid, true);
            if (processPath && processPath->process && processPath->process->alive() &&
                EqualNoCase(processPath->text, path) && hosted && hosted->size() == 1 &&
                EqualNoCase(hosted->front().name, service.name)) {
                pid = service.pid;
                break;
            }
        }
        if (!pid) {
            std::cout << "user push automatic rules test skipped: eligible service not running\n";
            return;
        }

        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), path, 47, 40047, pid);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_), "user push signature check did not start");
        Complete(f.app);
        const auto rules = f.app.rules_.ForApp(path);
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.queue_.empty() &&
                  rules.size() == 1 && rules[0].services.size() == 1 &&
                  rules[0].services[0].name == L"WpnUserService_*" && verdicts.size() == 1 &&
                  verdicts[0].second == pmkext::Verdict::Accept,
                  "user push service request was not resolved by the wildcard preset");
        std::cout << "user push automatic rules test passed\n";
    }

    static void Disabled(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), signedPath, 1, 40001);
        f.app.DrainIngest();
        CheckAuto(f.app.queue_.size() == 1 && f.app.autoRules_.autoRequests_.empty() &&
                  !f.app.autoRules_.autoSignature_ && Ingest::Instance().IsPending(id) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(), "disabled setting created a rule");
    }

    static void EnableForExisting(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), signedPath, 7, 40007);
        f.app.DrainIngest();
        CheckAuto(f.app.queue_.size() == 1, "existing request was not queued");
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        Ingest::Instance().Republish();
        f.app.DrainIngest();
        CheckAuto(f.app.queue_.empty() && f.app.autoRules_.autoSignature_,
                  "existing request was not moved to automatic verification");
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.queue_.empty() &&
                  f.app.rules_.Count() == 4 && verdicts.size() == 1,
                  "enabling automatic rules did not resolve the existing request");
    }

    static void Signed(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto first = IngestTestAccess::Park(Ingest::Instance(), signedPath, 2, 40002);
        const auto second = IngestTestAccess::Park(Ingest::Instance(), signedPath, 3, 40003);
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoSignature_ && f.app.queue_.empty(), "signature check did not start");
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(first) && !Ingest::Instance().IsPending(second) &&
                  verdicts.size() == 2 && f.app.queue_.empty(), "signed requests were not resolved together");
        CheckAuto(f.app.rules_.Count() == 4, "automatic mode did not choose the first matching browser template");
    }

    static void SignedCapturedPreset(const std::wstring& path, uint64_t id, size_t expectedRules,
                                     uint16_t localPort, uint16_t remotePort, Proto proto,
                                     const wchar_t* localAddress, const wchar_t* remoteAddress) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto request = IngestTestAccess::Park(Ingest::Instance(), path, id, localPort, 0,
                                                    remotePort, proto, localAddress, remoteAddress);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_), "captured preset signature check did not start");
        Complete(f.app);
        const auto rules = f.app.rules_.ForApp(path);
        CheckAuto(!Ingest::Instance().IsPending(request) && f.app.queue_.empty() &&
                  rules.size() == expectedRules && verdicts.size() == 1 &&
                  (verdicts[0].second == pmkext::Verdict::Accept ||
                   verdicts[0].second == pmkext::Verdict::PermanentAccept),
                  "signed captured preset did not resolve its request automatically");
    }

    static void UnattributedService(const std::wstring& path, uint64_t id, uint16_t remotePort,
                                    Proto proto = Proto::Tcp, uint16_t localPort = 41000,
                                    const wchar_t* localAddress = L"192.0.2.1",
                                    const wchar_t* remoteAddress = L"198.51.100.1") {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto request = IngestTestAccess::Park(Ingest::Instance(), path, id, localPort, 0, remotePort,
                                                    proto, localAddress, remoteAddress);
        f.app.DrainIngest();
        CheckAuto(Ingest::Instance().IsPending(request) && f.app.queue_.size() == 1 &&
                  !f.app.autoRules_.autoSignature_ && f.app.rules_.Count() == 0 && verdicts.empty(),
                  "service-only preset automatically allowed a process without the required service");
    }

    static void SignedPackage(const std::wstring& path) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), path, 8, 40008);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_), "package signature check did not start");
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.queue_.empty() &&
                  f.app.rules_.Count() == 3 && verdicts.size() == 1,
                  "signed package request was not resolved automatically");
    }

    static void ManualFallback(const std::wstring& path, bool hasTemplate) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), path, 4, 40004);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_) == hasTemplate, "unexpected signature check");
        Complete(f.app);
        CheckAuto(Ingest::Instance().IsPending(id) && f.app.queue_.size() == 1 &&
                  f.app.rules_.Count() == 0 && verdicts.empty(), "fallback lost or answered a request");
    }

    static void SignatureFailureManualIsolation(const std::wstring& signedPath,
                                                 const std::wstring& otherSignedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        // Временный отказ чтения без изменения содержимого подписанного файла.
        const HANDLE file = CreateFileW(signedPath.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
        CheckAuto(file != INVALID_HANDLE_VALUE, "cannot block signature verification access");
        const auto first = IngestTestAccess::Park(Ingest::Instance(), signedPath, 97, 40097);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_), "signature check did not start");
        Complete(f.app);
        CheckAuto(Ingest::Instance().IsPending(first) && f.app.queue_.contains(first) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "failed signature verification did not leave the request for manual handling");
        CloseHandle(file);

        Ingest::Instance().Republish();
        f.app.DrainIngest();
        CheckAuto(!f.app.autoRules_.autoSignature_ && f.app.autoRules_.empty() &&
                  f.app.queue_.size() == 1 && f.app.queue_.contains(first),
                  "republishing restarted signature verification of a manual request");
        const auto second = IngestTestAccess::Park(Ingest::Instance(), signedPath, 98, 40098);
        f.app.DrainIngest();
        Complete(f.app);
        CheckAuto(Ingest::Instance().IsPending(first) && Ingest::Instance().IsPending(second) &&
                  f.app.queue_.contains(first) && f.app.queue_.contains(second) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "signature retry automatically answered an existing manual request");

        const auto other = IngestTestAccess::Park(Ingest::Instance(), otherSignedPath, 99, 40099);
        f.app.DrainIngest();
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(other) && Ingest::Instance().IsPending(first) &&
                  Ingest::Instance().IsPending(second) && f.app.queue_.size() == 2 && verdicts.size() == 1,
                  "signature failure prevented another application's automatic rule");
        CheckAuto(Ingest::Instance().AnswerOnce(first, RuleAction::Block) &&
                  Ingest::Instance().AnswerOnce(second, RuleAction::Block),
                  "cannot answer signature failure requests manually");
        f.app.queue_.Prune();
        const auto next = IngestTestAccess::Park(Ingest::Instance(), signedPath, 100, 40100);
        f.app.DrainIngest();
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(next) && f.app.queue_.empty() &&
                  !f.app.rules_.ForApp(signedPath).empty() && verdicts.size() == 4,
                  "automatic rules did not resume after manual requests were answered");
    }

    static void OptionalSignature(const std::wstring& path) {
        TempDirectory dir;
        Rule rule;
        rule.appPath = path; rule.appName = L"Unsigned application"; rule.autoName = true;
        rule.conds = CondProto | CondDirection | CondRemotePort;
        rule.proto = Proto::Tcp; rule.dir = Dir::Out; rule.remotePorts = {{443, 443}};
        RulePresets::TemplateDocument optional;
        CheckAuto(RulePresets::TemplateFromRules(path, rule.appName, std::span(&rule, 1), optional) == ERROR_SUCCESS,
                  "cannot create optional-signature automatic fixture");
        auto strict = optional;
        strict.settings[L"order"] = L"0";
        strict.rules.front().rule.action = RuleAction::Drop;
        CheckAuto(RulePresets::SaveTemplate(dir.File(L"strict.ini"), strict) == ERROR_SUCCESS,
                  "cannot save strict automatic fixture");
        optional.settings[L"autowithoutsignature"] = L"1";
        optional.settings[L"order"] = L"1";
        CheckAuto(RulePresets::SaveTemplate(dir.File(L"optional.ini"), optional) == ERROR_SUCCESS,
                  "cannot save optional-signature automatic fixture");
        Disabled(path);
        {
            Fixture f;
            CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
            const auto id = IngestTestAccess::Park(Ingest::Instance(), path, 93, 40093);
            f.app.DrainIngest();
            const auto rules = f.app.rules_.ForApp(path);
            CheckAuto(!Ingest::Instance().IsPending(id) && f.app.queue_.empty() &&
                      !f.app.autoRules_.autoSignature_ && f.app.autoRules_.autoRequests_.empty() && rules.size() == 1 &&
                      rules.front().action == RuleAction::Allow && verdicts.size() == 1,
                      "optional template required a signature or applied a strict template");
        }
        {
            Fixture f;
            const auto id = IngestTestAccess::Park(Ingest::Instance(), path, 94, 40094, 0, 80);
            f.app.DrainIngest();
            CheckAuto(Ingest::Instance().IsPending(id) && f.app.queue_.size() == 1 &&
                      !f.app.autoRules_.autoSignature_ && f.app.rules_.Count() == 0 && verdicts.empty(),
                      "optional-signature template ignored connection conditions");
        }
        {
            Fixture f;
            CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
            const auto first = IngestTestAccess::Park(Ingest::Instance(), path, 95, 40095);
            f.app.DrainIngest();
            // После тайм-аута запрос остаётся на ручном решении даже при включении автоматики.
            f.app.autoRules_.autoManualRequestIds_.insert(first);
            CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
            const auto second = IngestTestAccess::Park(Ingest::Instance(), path, 96, 40096);
            f.app.DrainIngest();
            CheckAuto(Ingest::Instance().IsPending(first) && Ingest::Instance().IsPending(second) &&
                      f.app.queue_.size() == 2 && !f.app.autoRules_.autoSignature_ && f.app.rules_.Count() == 0 && verdicts.empty(),
                      "optional-signature rule closed an existing manual request");
        }
        optional.settings[L"autowithoutsignature"] = L"0";
        CheckAuto(RulePresets::SaveTemplate(dir.File(L"optional.ini"), optional) == ERROR_SUCCESS,
                  "cannot restore signature requirement");
        ManualFallback(path, true);
        CheckAuto(DeleteFileW(dir.File(L"strict.ini").c_str()) && DeleteFileW(dir.File(L"optional.ini").c_str()) &&
                  RulePresets::Load() == ERROR_SUCCESS, "cannot restore catalog after optional-signature test");
    }

    static void DisabledDuringCheck(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), signedPath, 5, 40005);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_), "signature check did not start");
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false), "setting write failed");
        Complete(f.app);
        CheckAuto(Ingest::Instance().IsPending(id) && f.app.queue_.size() == 1 &&
                  f.app.rules_.Count() == 0 && verdicts.empty(), "disabled check created a rule");
    }

    static void TimedOutRequests(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CheckAuto(gate != nullptr, "cannot create signature gate");
        StartBlocked(f.app, signedPath, gate);
        const auto first = IngestTestAccess::Park(Ingest::Instance(), signedPath, 10, 40010);
        const auto second = IngestTestAccess::Park(Ingest::Instance(), signedPath, 11, 40011);
        const ULONGLONG before = GetTickCount64();
        f.app.DrainIngest();
        const ULONGLONG after = GetTickCount64();
        CheckAuto(f.app.autoRules_.autoRequests_.size() == 2 && f.app.queue_.empty(), "blocked checks were not queued");
        for (const auto& request : f.app.autoRules_.autoRequests_)
            CheckAuto(request.deadline >= before + 5000 && request.deadline <= after + 5000,
                      "automatic request did not receive a five-second deadline");
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.empty(), "request returned before its deadline");

        f.app.askBusy_ = true;
        f.app.autoRules_.autoRequests_.front().deadline = GetTickCount64() - 1;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.contains(first) && !f.app.queue_.contains(second) &&
                  f.app.autoRules_.autoRequests_.size() == 1 && f.app.autoRules_.autoSignatureAbandoned_ &&
                  Ingest::Instance().IsPending(first) && verdicts.empty(),
                  "expired request was not returned while the UI was busy");
        Ingest::Instance().Republish();
        f.app.DrainIngest();
        CheckAuto(f.app.queue_.size() == 1 && f.app.queue_.contains(first) &&
                  f.app.autoRules_.autoRequests_.size() == 1 && !f.app.autoRules_.autoRequestIds_.contains(first),
                  "republishing restarted or duplicated an expired request");

        f.app.autoRules_.autoRequests_.front().deadline = GetTickCount64() - 1;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.autoRules_.autoRequests_.empty() && f.app.queue_.contains(first) &&
                  f.app.queue_.contains(second) && Ingest::Instance().IsPending(second) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "blocked worker prevented a later request from timing out");
        SetEvent(gate);
        CheckAuto(WaitForSingleObject(f.app.autoRules_.autoSignatureThread_, 30000) == WAIT_OBJECT_0,
                  "blocked signature check did not finish");
        f.app.ProcessAutoRules();
        CheckAuto(!f.app.autoRules_.autoSignature_ && f.app.queue_.size() == 2 &&
                  Ingest::Instance().IsPending(first) && Ingest::Instance().IsPending(second) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "late trusted result changed an expired request");
        CheckAuto(Ingest::Instance().AnswerOnce(first, RuleAction::Block) &&
                  Ingest::Instance().AnswerOnce(second, RuleAction::Block),
                  "could not answer expired requests manually");
        f.app.queue_.Prune();
        f.app.askBusy_ = false;
        const auto next = IngestTestAccess::Park(Ingest::Instance(), signedPath, 12, 40012);
        f.app.DrainIngest();
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(next) && f.app.rules_.Count() == 4 &&
                  verdicts.size() == 3, "automatic verification did not resume after a timeout");
        CloseHandle(gate);
    }

    static void ManualRequestIsolation(const std::wstring& signedPath,
                                       const std::wstring& otherSignedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CheckAuto(gate != nullptr, "cannot create signature gate");
        StartBlocked(f.app, signedPath, gate);
        const auto first = IngestTestAccess::Park(Ingest::Instance(), signedPath, 16, 40016);
        const auto second = IngestTestAccess::Park(Ingest::Instance(), signedPath, 17, 40017);
        f.app.DrainIngest();
        f.app.autoRules_.autoRequests_.front().deadline = GetTickCount64() - 1;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.contains(first) && f.app.autoRules_.autoRequests_.size() == 1,
                  "first request did not expire independently");
        SetEvent(gate);
        CheckAuto(WaitForSingleObject(f.app.autoRules_.autoSignatureThread_, 30000) == WAIT_OBJECT_0,
                  "blocked signature check did not finish");
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.contains(first) && f.app.queue_.contains(second) &&
                  f.app.autoRules_.autoRequests_.empty() && !f.app.autoRules_.autoSignature_ &&
                  Ingest::Instance().IsPending(first) && Ingest::Instance().IsPending(second) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(),
                  "automatic rule could close an expired request for the same application");
        Ingest::Instance().Republish();
        f.app.DrainIngest();
        CheckAuto(f.app.queue_.size() == 2 && f.app.autoRules_.autoRequests_.empty(),
                  "related manual request was retried automatically");

        const auto other = IngestTestAccess::Park(Ingest::Instance(), otherSignedPath, 18, 40018);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_),
                  "manual request prevented verification of another application");
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(other) && Ingest::Instance().IsPending(first) &&
                  Ingest::Instance().IsPending(second) && f.app.queue_.size() == 2 && verdicts.size() == 1,
                  "another application's automatic rule changed manual requests");
        CloseHandle(gate);
    }

    static void FinishedBeforeDeadline(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), signedPath, 13, 40013);
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoSignature_ &&
                  WaitForSingleObject(f.app.autoRules_.autoSignatureThread_, 30000) == WAIT_OBJECT_0,
                  "signature check did not finish");
        const ULONGLONG now = GetTickCount64();
        f.app.autoRules_.autoSignature_->finishedAt = now - 2;
        f.app.autoRules_.autoRequests_.front().deadline = now - 1;
        f.app.askBusy_ = true;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.empty() && f.app.autoRules_.autoRequests_.size() == 1 &&
                  Ingest::Instance().IsPending(id) && verdicts.empty(),
                  "a timely verification expired while the UI was busy");
        f.app.askBusy_ = false;
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.rules_.Count() == 4 &&
                  verdicts.size() == 1, "timely verification did not resume after the UI became available");
    }

    static void FinishedAfterDeadline(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), signedPath, 14, 40014);
        f.app.DrainIngest();
        CheckAuto(f.app.autoRules_.autoSignature_ &&
                  WaitForSingleObject(f.app.autoRules_.autoSignatureThread_, 30000) == WAIT_OBJECT_0,
                  "signature check did not finish");
        const ULONGLONG now = GetTickCount64();
        f.app.autoRules_.autoSignature_->finishedAt = now;
        f.app.autoRules_.autoRequests_.front().deadline = now - 1;
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.contains(id) && !f.app.autoRules_.autoSignature_ &&
                  Ingest::Instance().IsPending(id) && f.app.rules_.Count() == 0 && verdicts.empty(),
                  "late verification created an automatic rule");
    }

    static void TimeoutTimer(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CheckAuto(gate != nullptr, "cannot create signature gate");
        StartBlocked(f.app, signedPath, gate);
        const auto id = IngestTestAccess::Park(Ingest::Instance(), signedPath, 15, 40015);
        f.app.DrainIngest();
        const HWND window = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0,
                                             HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
        CheckAuto(window != nullptr, "cannot create timer window");
        f.app.hwnd_ = window;
        const HWND otherWindow = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0,
                                                 HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
        CheckAuto(otherWindow != nullptr, "cannot create unrelated timer window");
        // Таймер другого окна не должен прерывать ожидание этого окна.
        constexpr UINT_PTR kOtherTimerId = 4;
        CheckAuto(SetTimer(otherWindow, kOtherTimerId, 10, nullptr) != 0,
                  "cannot start unrelated timer");
        constexpr UINT_PTR kWatchdogTimerId = kAutoRulesTimerId + 1;
        CheckAuto(SetTimer(window, kWatchdogTimerId, 8000, nullptr) != 0,
                  "cannot start watchdog timer");
        // Раннее сообщение не должно возвращать запрос раньше срока.
        f.app.autoRules_.autoRequests_.front().deadline = GetTickCount64() + 10000;
        f.app.ScheduleAutoRulesTimer();
        CheckAuto(PostMessageW(window, WM_TIMER, kAutoRulesTimerId, 0) != FALSE,
                  "cannot post early timer message");
        MSG message{};
        CheckAuto(GetMessageW(&message, window, WM_TIMER, WM_TIMER) > 0 &&
                  message.wParam == kAutoRulesTimerId, "early timer message was not received");
        KillTimer(window, kAutoRulesTimerId);
        f.app.ProcessAutoRules();
        CheckAuto(f.app.queue_.empty() && Ingest::Instance().IsPending(id) &&
                  f.app.autoRules_.autoRequests_.size() == 1 && f.app.rules_.Count() == 0 && verdicts.empty(),
                  "early timer changed the pending request");

        // Пятисекундный срок отдельно проверяется в TimedOutRequests.
        const ULONGLONG deadline = GetTickCount64() + 250;
        f.app.autoRules_.autoRequests_.front().deadline = deadline;
        f.app.ScheduleAutoRulesTimer();
        do {
            CheckAuto(GetMessageW(&message, window, WM_TIMER, WM_TIMER) > 0,
                      "cannot retrieve automatic request timer message");
            CheckAuto(message.wParam != kWatchdogTimerId, "automatic request timer did not return the request");
            CheckAuto(message.wParam == kAutoRulesTimerId, "automatic request timer used the wrong ID");
            KillTimer(window, kAutoRulesTimerId);
            f.app.ProcessAutoRules();
            if (!f.app.queue_.contains(id))
                CheckAuto(Ingest::Instance().IsPending(id) && f.app.autoRules_.autoRequests_.size() == 1 &&
                          f.app.rules_.Count() == 0 && verdicts.empty(),
                          "early timer changed the pending request");
        } while (!f.app.queue_.contains(id));
        CheckAuto(GetTickCount64() >= deadline && Ingest::Instance().IsPending(id) &&
                  f.app.rules_.Count() == 0 && verdicts.empty(), "timer did not return the request on time");
        MSG otherMessage{};
        CheckAuto(PeekMessageW(&otherMessage, otherWindow, WM_TIMER, WM_TIMER, PM_REMOVE) &&
                  otherMessage.wParam == kOtherTimerId, "unrelated timer did not fire");
        SetEvent(gate);
        CheckAuto(WaitForSingleObject(f.app.autoRules_.autoSignatureThread_, 30000) == WAIT_OBJECT_0,
                  "blocked signature check did not finish");
        f.app.ProcessAutoRules();
        KillTimer(otherWindow, kOtherTimerId);
        KillTimer(window, kWatchdogTimerId);
        DestroyWindow(otherWindow);
        f.app.hwnd_ = nullptr;
        DestroyWindow(window);
        CloseHandle(gate);
    }

    static void ShutdownDuringCheck(const std::wstring& signedPath) {
        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        const HANDLE destroyed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CheckAuto(gate && destroyed, "cannot create shutdown events");
        auto app = std::make_unique<App>();
        StartBlocked(*app, signedPath, gate);
        std::weak_ptr<AutoSignatureCheck> check = app->autoRules_.autoSignature_;
        HANDLE worker = nullptr;
        CheckAuto(DuplicateHandle(GetCurrentProcess(), app->autoRules_.autoSignatureThread_, GetCurrentProcess(),
                                  &worker, 0, FALSE, DUPLICATE_SAME_ACCESS),
                  "cannot retain worker handle");
        std::thread shutdown([owned = std::move(app), destroyed]() mutable {
            owned.reset();
            SetEvent(destroyed);
        });
        const DWORD result = WaitForSingleObject(destroyed, 3000);
        const bool workerOwnsCheck = !check.expired();
        SetEvent(gate);
        shutdown.join();
        const DWORD finished = WaitForSingleObject(worker, 30000);
        CloseHandle(worker);
        CloseHandle(destroyed);
        CloseHandle(gate);
        CheckAuto(result == WAIT_OBJECT_0 && workerOwnsCheck && finished == WAIT_OBJECT_0 && check.expired(),
                  "application shutdown waited for or invalidated a blocked signature check");
    }

    static void OldSession(const std::wstring& signedPath) {
        Fixture f;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
        const auto id = IngestTestAccess::Park(Ingest::Instance(), signedPath, 6, 40006);
        f.app.DrainIngest();
        CheckAuto(static_cast<bool>(f.app.autoRules_.autoSignature_), "signature check did not start");
        Ingest::Instance().EndDriverSession(testSession.End());
        Ingest::Instance().BeginDriverSession(testSession.Begin());
        Complete(f.app);
        CheckAuto(!Ingest::Instance().IsPending(id) && f.app.queue_.empty() &&
                  f.app.rules_.Count() == 0 && verdicts.empty(), "stale session created a rule");
    }
};

void GeneratedIgmp(const std::wstring& dbPath) {
    std::atomic_bool cancel{false};
    size_t progressCalls = 0;
    const auto result = RuleGenerator::VerifyCandidates({}, {}, cancel,
        [&](size_t completed, size_t total) {
            CheckAuto(completed == 0 && total == 0, "empty generation reported invalid progress");
            ++progressCalls;
        });
    CheckAuto(!result.cancelled && result.files.empty() && result.rules.size() == 2 && progressCalls == 1,
              "generation without files did not create both IGMP rules");
    IpAddr multicast;
    CheckAuto(ParseIpAddr(L"224.0.0.0", multicast), "invalid IGMP test address");
    for (Dir direction : {Dir::Out, Dir::In}) {
        const auto rule = std::find_if(result.rules.begin(), result.rules.end(),
            [&](const Rule& item) { return item.dir == direction; });
        CheckAuto(rule != result.rules.end() && rule->scope == RuleScope::PostApp &&
                  rule->appPath.empty() && rule->enabled && rule->action == RuleAction::Allow &&
                  rule->proto == ProtoFromNumber(2) &&
                  rule->conds == (CondProto | CondDirection | CondPidZero |
                                  (direction == Dir::Out ? CondRemoteAddr : CondLocalAddr)) &&
                  rule->remotePorts.empty() && rule->localPorts.empty(),
                  "generated IGMP rule lost its scope or restrictions");
        const auto& addresses = direction == Dir::Out ? rule->remoteAddrs : rule->localAddrs;
        const auto& otherAddresses = direction == Dir::Out ? rule->localAddrs : rule->remoteAddrs;
        CheckAuto(addresses.size() == 1 && addresses.front().addr == multicast &&
                  addresses.front().prefix == 4 && otherAddresses.empty(),
                  "generated IGMP rule lost its multicast range");

        AskRequest request;
        request.dir = direction;
        IpAddr local, remote;
        CheckAuto(ParseIpAddr(direction == Dir::Out ? L"192.0.2.1" : L"224.0.0.1", local) &&
                  ParseIpAddr(direction == Dir::Out ? L"224.0.0.22" : L"192.0.2.2", remote),
                  "invalid IGMP test flow");
        request.key = MakeFlowKey(ProtoFromNumber(2), local, remote, 0, 0);
        CheckAuto(RuleStore::MatchesRule(*rule, request.ToQuery()),
                  "generated IGMP rule did not match multicast traffic");
        request.pid = 4;
        CheckAuto(!RuleStore::MatchesRule(*rule, request.ToQuery()),
                  "generated IGMP rule matched a different PID");
        request.pid = 0;
        request.key.proto = Proto::Udp;
        CheckAuto(!RuleStore::MatchesRule(*rule, request.ToQuery()),
                  "generated IGMP rule matched a different protocol");
        request.key.proto = ProtoFromNumber(2);
        request.key.source = TrafficSource::Ndis;
        CheckAuto(!RuleStore::MatchesRule(*rule, request.ToQuery()),
                  "generated IGMP rule matched NDIS traffic");
        request.key.source = TrafficSource::Host;
        request.dir = direction == Dir::Out ? Dir::In : Dir::Out;
        CheckAuto(!RuleStore::MatchesRule(*rule, request.ToQuery()),
                  "generated IGMP rule matched the wrong direction");
        request.dir = direction;
        IpAddr unicast;
        CheckAuto(ParseIpAddr(L"192.0.2.3", unicast), "invalid unicast test address");
        if (direction == Dir::Out) request.key.remote = unicast;
        else request.key.local = unicast;
        CheckAuto(!RuleStore::MatchesRule(*rule, request.ToQuery()),
                  "generated IGMP rule matched a unicast address");
    }
    RuleStore store;
    std::wstring error;
    CheckAuto(store.AttachDatabase(dbPath, error) &&
              RulePresets::ApplyGenerated(store, result.rules) == 2 && store.dbError().empty(),
              "generated IGMP rules were not saved");
    store.DetachDatabase();
    RuleStore loaded;
    CheckAuto(loaded.LoadOnce(dbPath, error) && loaded.PostApps().size() == 2 &&
              RulePresets::ApplyGenerated(loaded, result.rules) == 0,
              "reloaded IGMP rules were lost or duplicated");
    for (Dir direction : {Dir::Out, Dir::In}) {
        AskRequest request;
        request.dir = direction;
        IpAddr local, remote;
        CheckAuto(ParseIpAddr(direction == Dir::Out ? L"192.0.2.1" : L"224.0.0.1", local) &&
                  ParseIpAddr(direction == Dir::Out ? L"224.0.0.22" : L"192.0.2.2", remote),
                  "invalid persisted IGMP test flow");
        request.key = MakeFlowKey(ProtoFromNumber(2), local, remote, 0, 0);
        Rule matched;
        CheckAuto(loaded.Match(request.ToQuery(), matched) && matched.dir == direction &&
                  matched.scope == RuleScope::PostApp,
                  "reloaded IGMP rule did not match in the rule store");
    }
    const auto cancelled = RuleGenerator::VerifyCandidates({}, {}, cancel,
        [&](size_t, size_t) { cancel.store(true); });
    CheckAuto(cancelled.cancelled && cancelled.rules.empty() && cancelled.files.empty(),
              "cancelled empty generation retained IGMP rules");
}

void GeneratedRules(const std::wstring& signedPath, const std::wstring& unsignedPath,
                    const std::wstring& servicePath) {
    const auto browser = RulePresets::Generate(signedPath, {});
    CheckAuto(browser.size() > 2, "generation did not include complete browser templates");
    CheckAuto(std::any_of(browser.begin(), browser.end(), [](const Rule& rule) {
        return rule.proto == Proto::Tcp && std::any_of(rule.remotePorts.begin(), rule.remotePorts.end(),
            [](const PortItem& port) { return port.from <= 80 && port.to >= 80; });
    }), "generation omitted HTTP not associated with a current connection");
    CheckAuto(std::any_of(browser.begin(), browser.end(), [](const Rule& rule) {
        return rule.proto == Proto::Tcp && std::any_of(rule.remotePorts.begin(), rule.remotePorts.end(),
            [](const PortItem& port) { return port.from <= 443 && port.to >= 443; });
    }), "generation omitted HTTPS");

    RuleStore store;
    Rule disabled = browser.front();
    disabled.enabled = false;
    const uint64_t disabledId = store.Add(disabled);
    Rule manual = browser.front();
    manual.action = manual.action == RuleAction::Allow ? RuleAction::Block : RuleAction::Allow;
    const uint64_t manualId = store.Add(manual);
    const auto igmp = RulePresets::GenerateSystem();
    CheckAuto(igmp.size() == 2, "missing IGMP presets");
    const auto outgoing = std::find_if(igmp.begin(), igmp.end(),
        [](const Rule& rule) { return rule.dir == Dir::Out; });
    const auto incoming = std::find_if(igmp.begin(), igmp.end(),
        [](const Rule& rule) { return rule.dir == Dir::In; });
    CheckAuto(outgoing != igmp.end() && incoming != igmp.end(), "missing IGMP preset direction");
    Rule disabledIgmp = *outgoing;
    disabledIgmp.enabled = false;
    const uint64_t disabledIgmpId = store.Add(disabledIgmp);
    Rule manualIgmp = *outgoing;
    manualIgmp.action = RuleAction::Block;
    const uint64_t manualIgmpId = store.Add(manualIgmp);
    Rule global = *incoming;
    global.scope = RuleScope::Global;
    const uint64_t globalId = store.Add(global);
    auto generated = browser;
    generated.insert(generated.end(), igmp.begin(), igmp.end());
    const uint64_t before = store.version();
    const size_t added = RulePresets::ApplyGenerated(store, generated);
    CheckAuto(added > 0 && store.version() == before + 1,
              "generated rules were not saved as one batch");
    Rule existing;
    CheckAuto(store.Get(disabledId, existing) && !existing.enabled && existing.priority == 0,
              "generation enabled or moved a disabled rule");
    CheckAuto(store.Get(manualId, existing) && existing.priority == 1,
              "generation moved a manual rule");
    CheckAuto(store.Get(disabledIgmpId, existing) && !existing.enabled && existing.priority == 0,
              "generation enabled or moved a disabled IGMP rule");
    CheckAuto(store.Get(manualIgmpId, existing) && existing.priority == 1 &&
              existing.action == RuleAction::Block,
              "generation changed a manual post-app rule");
    CheckAuto(store.Get(globalId, existing) && existing.scope == RuleScope::Global &&
              store.PostApps().size() == 3 && store.PostApps().back().dir == Dir::In &&
              store.PostApps().back().enabled && store.PostApps().back().priority == 2,
              "generation mixed rule groups or omitted the incoming IGMP rule");
    const uint64_t after = store.version();
    CheckAuto(RulePresets::ApplyGenerated(store, generated) == 0 && store.version() == after,
              "repeat generation duplicated rules or rebuilt the store");

    const std::wstring svchost = SystemDirFile(L"svchost.exe");
    CheckAuto(RulePresets::Generate(svchost, {}).empty(),
              "generation created an unrestricted svchost fallback");
    ServiceEntry dns;
    dns.name = L"Dnscache";
    auto serviceRules = RulePresets::Generate(svchost, {{dns, true}});
    CheckAuto(!serviceRules.empty(), "generation missed the DNS service");
    for (const Rule& rule : serviceRules)
        CheckAuto((rule.conds & CondService) && rule.services.size() == 1 &&
                  EqualNoCase(rule.services.front().name, dns.name),
                  "generated svchost rule was not restricted to the verified service");
    ServiceEntry sharedAccess;
    sharedAccess.name = L"SharedAccess";
    serviceRules = RulePresets::Generate(svchost, {{sharedAccess, true}});
    CheckAuto(serviceRules.size() == 4 &&
              std::all_of(serviceRules.begin(), serviceRules.end(), [&](const Rule& rule) {
                  return rule.scope == RuleScope::App && rule.appPath == svchost &&
                         rule.action == RuleAction::Allow && (rule.conds & CondService) &&
                         rule.services.size() == 1 && rule.services.front().name == sharedAccess.name;
              }) && std::count_if(serviceRules.begin(), serviceRules.end(), [](const Rule& rule) {
                  return rule.proto == Proto::Udp && rule.dir == Dir::Unknown &&
                         rule.conds == (CondProto | CondService | CondLocalPort) &&
                         rule.localPorts.size() == 1 && rule.localPorts[0].from == 53 &&
                         rule.localPorts[0].to == 53 && rule.remotePorts.empty() &&
                         rule.localAddrs.empty() && rule.remoteAddrs.empty();
              }) == 1, "generation omitted SharedAccess DNS or changed the existing DHCP rules");
    ServiceEntry insider;
    insider.name = L"wisvc";
    serviceRules = RulePresets::Generate(svchost, {{insider, true}});
    CheckAuto(serviceRules.size() == 1 && serviceRules[0].proto == Proto::Tcp &&
              serviceRules[0].conds == (CondProto | CondDirection | CondService | CondRemotePort) &&
              serviceRules[0].services.size() == 1 && serviceRules[0].services[0].name == insider.name &&
              serviceRules[0].remotePorts.size() == 2 && serviceRules[0].remotePorts[0].from == 443 &&
              serviceRules[0].remotePorts[1].from == 80,
              "generation omitted the service-scoped wisvc HTTP/HTTPS rule");
    ServiceEntry xboxAuth;
    xboxAuth.name = L"XblAuthManager";
    CheckAuto(RulePresets::MayUseService({}, xboxAuth.name) &&
              RulePresets::MayUseService(L"svchost.exe", xboxAuth.name) &&
              !RulePresets::MayUseService(L"other.exe", xboxAuth.name),
              "generation discovery missed or widened the Xbox authentication service");
    serviceRules = RulePresets::Generate(svchost, {{xboxAuth, true}});
    CheckAuto(serviceRules.size() == 1 && serviceRules[0].scope == RuleScope::App &&
              serviceRules[0].appPath == svchost && serviceRules[0].action == RuleAction::Allow &&
              serviceRules[0].proto == Proto::Tcp && serviceRules[0].dir == Dir::Out &&
              serviceRules[0].conds == (CondProto | CondDirection | CondService | CondRemotePort) &&
              serviceRules[0].services.size() == 1 && serviceRules[0].services[0].name == xboxAuth.name &&
              serviceRules[0].remotePorts.size() == 2 && serviceRules[0].remotePorts[0].from == 443 &&
              serviceRules[0].remotePorts[0].to == 443 && serviceRules[0].remotePorts[1].from == 80 &&
              serviceRules[0].remotePorts[1].to == 80 && serviceRules[0].localPorts.empty() &&
              serviceRules[0].remoteAddrs.empty() && serviceRules[0].localAddrs.empty(),
              "generation omitted or widened the service-scoped XblAuthManager HTTP/HTTPS rule");
    ServiceEntry userPush;
    userPush.name = L"WpnUserService_test";
    userPush.display = L"Push notifications for test user";
    ServiceEntry otherUserPush = userPush;
    otherUserPush.name = L"WPNUSERSERVICE_other";
    serviceRules = RulePresets::Generate(svchost, {{userPush, true}, {otherUserPush, true}, {userPush, true}});
    CheckAuto(serviceRules.size() == 1 && serviceRules[0].appPath == svchost &&
              serviceRules[0].proto == Proto::Tcp && serviceRules[0].dir == Dir::Out &&
              serviceRules[0].conds == (CondProto | CondDirection | CondService | CondRemotePort) &&
              serviceRules[0].remotePorts.size() == 1 && serviceRules[0].remotePorts[0].from == 443 &&
              serviceRules[0].remotePorts[0].to == 443 && serviceRules[0].services.size() == 1 &&
              serviceRules[0].services[0].name == L"WpnUserService_*" &&
              serviceRules[0].services[0].display.empty() &&
              serviceRules[0].name.find(L"WpnUserService_*") != std::wstring::npos,
              "generation lost the user push wildcard or duplicated user instances");
    const auto& pushPattern = serviceRules[0].services[0].name;
    CheckAuto(ServiceNameMatches(pushPattern, L"WpnUserService_new") &&
              !ServiceNameMatches(pushPattern, L"WpnService") &&
              !ServiceNameMatches(pushPattern, L"OtherService"),
              "generated user push mask rejected future instances or accepted another service");
    RuleStore pushStore;
    CheckAuto(RulePresets::ApplyGenerated(pushStore, serviceRules) == 1 &&
              RulePresets::ApplyGenerated(pushStore, RulePresets::Generate(svchost, {{otherUserPush, true}})) == 0 &&
              pushStore.Count() == 1, "user instance change duplicated the generated wildcard rule");
    CheckAuto(RulePresets::Generate(L"C:\\Temp\\svchost.exe", {{dns, true}, {userPush, true}, {xboxAuth, true}}).empty(),
              "generation accepted a non-system host for a system service");

    std::atomic_bool cancel{false};
    size_t last = 0, total = 0;
    auto result = RuleGenerator::VerifyCandidates({signedPath, unsignedPath}, {}, cancel,
        [&](size_t completed, size_t count) {
            CheckAuto(completed >= last && completed <= count, "invalid generation progress");
            last = completed;
            total = count;
        });
    CheckAuto(!result.cancelled && total == 2 && last == 2 && result.rules.size() > 2 &&
              std::count_if(result.rules.begin(), result.rules.end(), [](const Rule& rule) {
                  return rule.scope == RuleScope::PostApp;
              }) == 2 &&
              std::all_of(result.rules.begin(), result.rules.end(), [&](const Rule& rule) {
                  return rule.scope == RuleScope::PostApp || EqualNoCase(rule.appPath, signedPath);
              }), "generation accepted an unsigned file or rejected a signed file");
    HANDLE write = CreateFileW(signedPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (write != INVALID_HANDLE_VALUE) CloseHandle(write);
    CheckAuto(write == INVALID_HANDLE_VALUE, "verified file was not locked until application");
    result = {};

    cancel.store(false);
    result = RuleGenerator::VerifyCandidates({signedPath, unsignedPath}, {}, cancel,
        [&](size_t completed, size_t) { if (completed == 1) cancel.store(true); });
    CheckAuto(result.cancelled && result.rules.empty() && result.files.empty(),
              "cancelled generation retained partial results");

    ServiceEntry teamViewer;
    teamViewer.name = L"TeamViewer";
    RuleGenerator::ServiceCandidate service{teamViewer, servicePath, unsignedPath};
    cancel.store(false);
    result = RuleGenerator::VerifyCandidates({servicePath}, {service}, cancel, {});
    CheckAuto(result.rules.size() == 2 && std::all_of(result.rules.begin(), result.rules.end(),
        [](const Rule& rule) { return rule.scope == RuleScope::PostApp; }),
        "service with unsigned DLL received rules");
    result = {};
    service.dll = signedPath;
    result = RuleGenerator::VerifyCandidates({servicePath}, {service}, cancel, {});
    CheckAuto(result.rules.size() > 2 && std::all_of(result.rules.begin(), result.rules.end(),
        [](const Rule& rule) {
            return rule.scope == RuleScope::PostApp ||
                ((rule.conds & CondService) && rule.services.size() == 1 &&
                 EqualNoCase(rule.services.front().name, L"TeamViewer"));
        }), "verified service did not receive service-restricted rules");
    result = {};
    service.image = unsignedPath;
    result = RuleGenerator::VerifyCandidates({unsignedPath}, {service}, cancel, {});
    CheckAuto(result.rules.size() == 2 && result.files.empty() &&
              std::all_of(result.rules.begin(), result.rules.end(),
                  [](const Rule& rule) { return rule.scope == RuleScope::PostApp; }),
              "generation unnecessarily verified a DLL of an untrusted host");
    result = {};
    for (bool trustedDll : {false, true}) {
        const std::wstring& dll = trustedDll ? signedPath : unsignedPath;
        result = RuleGenerator::VerifyCandidates({svchost},
            {{userPush, svchost, dll}, {otherUserPush, svchost, dll}}, cancel, {});
        CheckAuto(result.rules.size() == (trustedDll ? 3u : 2u) &&
                  std::all_of(result.rules.begin(), result.rules.end(), [&](const Rule& rule) {
                      return rule.scope == RuleScope::PostApp ||
                          (trustedDll && rule.appPath == svchost && (rule.conds & CondService) &&
                           rule.services.size() == 1 && rule.services[0].name == L"WpnUserService_*");
                  }), "user push wildcard bypassed DLL verification or duplicated verified instances");
        result = {};
    }
}

void GeneratedServiceDllIsolation(const std::wstring& signedPath, const std::wstring& unsignedPath) {
    std::atomic_bool cancel{false};
    for (const wchar_t* host : {L"app_service", L"service", L"system_service_group"}) {
        TempDirectory directory;
        const std::wstring image = wcscmp(host, L"app_service") == 0 ? signedPath : SystemDirFile(L"cmd.exe");
        Rule rule;
        rule.appPath = image;
        rule.autoName = true;
        rule.conds = CondProto | CondDirection | CondRemotePort | CondService;
        rule.proto = Proto::Tcp;
        rule.dir = Dir::Out;
        rule.remotePorts = {{443, 443}};
        rule.services = {{L"RegressionServiceA", L"Regression service A"}};
        RulePresets::TemplateDocument relaxed;
        CheckAuto(RulePresets::TemplateFromRules(image, L"Service DLL regression", std::span(&rule, 1), relaxed)
                      == ERROR_SUCCESS, "cannot prepare service DLL template");
        relaxed.settings[L"host"] = host;
        relaxed.settings[L"services"] = L"RegressionServiceA;RegressionServiceB";
        relaxed.rules.front().bindServices = true;
        relaxed.rules.front().rule.services.clear();
        CheckAuto(RulePresets::SaveTemplate(directory.File(L"relaxed.ini"), relaxed) == ERROR_SUCCESS &&
                  RulePresets::Load(directory.path) == ERROR_SUCCESS, "cannot load relaxed service template");
        ServiceEntry entry;
        entry.name = L"RegressionServiceA";
        entry.type = SERVICE_WIN32_OWN_PROCESS;
        RuleGenerator::ServiceCandidate candidate{entry, image, {}};
        auto result = RuleGenerator::VerifyCandidates({image}, {candidate}, cancel, {});
        CheckAuto(!result.cancelled && result.rules.size() == 1,
                  "service without DLL did not receive its relaxed template");
        result = {};

        auto strict = relaxed;
        strict.settings[L"requireservicedll"] = L"1";
        strict.rules.front().rule.remotePorts = {{80, 80}};
        CheckAuto(RulePresets::SaveTemplate(directory.File(L"strict.ini"), strict) == ERROR_SUCCESS &&
                  RulePresets::Load(directory.path) == ERROR_SUCCESS, "cannot load strict service template");
        result = RuleGenerator::VerifyCandidates({image}, {candidate}, cancel, {});
        CheckAuto(result.rules.size() == 1 && result.rules.front().remotePorts.size() == 1 &&
                  result.rules.front().remotePorts.front().from == 443,
                  "strict DLL template suppressed the relaxed template or bypassed its DLL requirement");
        result = {};
        candidate.entry.type = SERVICE_WIN32_SHARE_PROCESS;
        result = RuleGenerator::VerifyCandidates({image}, {candidate}, cancel, {});
        CheckAuto(result.rules.empty(), "shared-process service without DLL received a relaxed rule");
        result = {};
        candidate.entry.type = SERVICE_WIN32_OWN_PROCESS;
        candidate.dll = SystemDirFile(L"cmd.exe");
        result = RuleGenerator::VerifyCandidates({image}, {candidate}, cancel, {});
        CheckAuto(result.rules.size() == 2, "trusted service DLL did not enable both templates");
        result = {};

        auto withoutDll = candidate;
        withoutDll.entry.name = L"RegressionServiceB";
        withoutDll.dll.clear();
        result = RuleGenerator::VerifyCandidates({image}, {withoutDll, candidate}, cancel, {});
        size_t relaxedServices = 0, strictServices = 0;
        for (const auto& generated : result.rules) {
            CheckAuto((generated.conds & CondService) && generated.remotePorts.size() == 1,
                      "mixed DLL verification lost the service or TCP port restriction");
            if (generated.remotePorts.front().from == 443) relaxedServices += generated.services.size();
            else if (generated.remotePorts.front().from == 80) {
                strictServices += generated.services.size();
                CheckAuto(generated.services.size() == 1 && generated.services.front().name == entry.name,
                          "strict template accepted a service without a verified DLL");
            } else CheckAuto(false, "service DLL template changed its port");
        }
        CheckAuto(relaxedServices == 2 && strictServices == 1,
                  "DLL verification was shared across different services or lost a relaxed service");
        result = {};
        candidate.dll = unsignedPath;
        result = RuleGenerator::VerifyCandidates({image}, {candidate}, cancel, {});
        CheckAuto(result.rules.empty(), "untrusted configured DLL received service rules");
        result = {};
        candidate.dll = directory.File(L"missing.dll");
        result = RuleGenerator::VerifyCandidates({image}, {candidate}, cancel, {});
        CheckAuto(result.rules.empty(), "unavailable configured DLL received service rules");
        result = {};

        CheckAuto(DeleteFileW(directory.File(L"relaxed.ini").c_str()) &&
                  RulePresets::Load(directory.path) == ERROR_SUCCESS, "cannot load strict-only service template");
        candidate.dll.clear();
        result = RuleGenerator::VerifyCandidates({image}, {candidate}, cancel, {});
        CheckAuto(result.rules.empty(), "strict-only template generated a rule without a DLL");
        result = {};
        CheckAuto(DeleteFileW(directory.File(L"strict.ini").c_str()) &&
                  RulePresets::Load() == ERROR_SUCCESS, "cannot restore catalog after service DLL test");
    }
}

void TestAutoRuleRegressions() {
    TempDirectory files, templates;
    const std::wstring signedPath = files.File(L"chrome.exe");
    const std::wstring otherSignedPath = files.File(L"msedge.exe");
    const std::wstring unsignedPath = files.File(L"curl.exe");
    wchar_t self[MAX_PATH]{};
    CheckAuto(GetModuleFileNameW(nullptr, self, MAX_PATH) &&
              CopyFileW(SystemDirFile(L"cmd.exe").c_str(), signedPath.c_str(), TRUE) &&
              CopyFileW(SystemDirFile(L"cmd.exe").c_str(), otherSignedPath.c_str(), TRUE) &&
              CopyFileW(self, unsignedPath.c_str(), TRUE), "cannot prepare regression executables");
    Rule rule;
    rule.appPath = signedPath;
    rule.autoName = true;
    rule.conds = CondProto | CondDirection | CondRemotePort;
    rule.proto = Proto::Tcp;
    rule.dir = Dir::Out;
    rule.remotePorts = {{443, 443}};
    RulePresets::TemplateDocument document;
    CheckAuto(RulePresets::TemplateFromRules(signedPath, L"Automatic rule regression", std::span(&rule, 1), document)
                  == ERROR_SUCCESS, "cannot prepare automatic TCP template");
    document.settings[L"executables"] = L"chrome.exe;msedge.exe;curl.exe";
    CheckAuto(RulePresets::SaveTemplate(templates.File(L"regression.ini"), document) == ERROR_SUCCESS &&
              RulePresets::Load(templates.path) == ERROR_SUCCESS, "cannot load automatic TCP template");
    std::wstring error;
    CheckAuto(Settings::Open(files.File(L"settings.db"), error), "cannot open regression settings");
    AppStorageTestAccess::Disabled(signedPath);
    AppStorageTestAccess::SignedCapturedPreset(signedPath, 110, 1, 40110, 443,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignatureFailureManualIsolation(signedPath, otherSignedPath);
    AppStorageTestAccess::ManualFallback(unsignedPath, true);
    Settings::Close();
    CheckAuto(DeleteFileW(templates.File(L"regression.ini").c_str()) &&
              RulePresets::Load() == ERROR_SUCCESS, "cannot restore catalog after signature regression");
    std::cout << "Signature failure manual isolation passed\n";
    GeneratedServiceDllIsolation(signedPath, unsignedPath);
    std::cout << "Per-template service DLL isolation passed for all service host types\n";
}

void GeneratedExecutableSelection(const std::wstring& systemExe) {
    TempDirectory dir;
    const wchar_t* excluded[] = {
        L"CURL.EXE", L"wget.exe", L"PWSH.exe", L"powershell.exe",
        L"PYTHON.exe", L"python3.exe", L"Perl.exe"
    };
    std::vector<std::wstring> candidates;
    const auto executables = RulePresets::Executables();
    for (const wchar_t* name : excluded) {
        const std::wstring path = dir.File(name);
        CheckAuto(CopyFileW(systemExe.c_str(), path.c_str(), FALSE), "cannot copy excluded executable");
        candidates.push_back(path);
        CheckAuto(RulePresets::ExcludedFromGeneration(path) && RulePresets::Generate(path, {}).empty() &&
                  std::none_of(executables.begin(), executables.end(),
                      [&](const std::wstring& item) { return EqualNoCase(item, name); }),
                  "excluded executable was retained in generation");
    }
    CheckAuto(!RulePresets::ExcludedFromGeneration(L"C:\\curl.exe\\winget.exe") &&
              !RulePresets::ExcludedFromGeneration(L"C:\\Apps\\mycurl.exe") &&
              !RulePresets::ExcludedFromGeneration(L"C:\\Apps\\python3.exe.backup"),
              "generation excluded a different executable");
    for (const wchar_t* name : {L"curl.exe", L"wget.exe"}) {
        AskRequest request;
        request.appPath = dir.File(name);
        request.key.proto = Proto::Tcp;
        request.key.rport = 443;
        request.dir = Dir::Out;
        CheckAuto(!RulePresets::Suggest(request).empty(),
                  "generation exclusion removed a manual preset");
    }

    const std::wstring visualStudio = dir.File(L"devenv.exe");
    const std::wstring winget = dir.File(L"winget.exe");
    CheckAuto(CopyFileW(systemExe.c_str(), visualStudio.c_str(), FALSE) &&
              CopyFileW(systemExe.c_str(), winget.c_str(), FALSE), "cannot copy allowed executables");
    candidates.push_back(visualStudio);
    candidates.push_back(winget);
    CheckAuto(std::any_of(executables.begin(), executables.end(), [](const std::wstring& item) {
                  return EqualNoCase(item, L"devenv.exe");
              }) && std::any_of(executables.begin(), executables.end(), [](const std::wstring& item) {
                  return EqualNoCase(item, L"winget.exe");
              }), "generation omitted an allowed executable");

    ServiceEntry excludedService;
    excludedService.name = L"ExcludedService";
    const RuleGenerator::ServiceCandidate service{excludedService, candidates.front(), systemExe};
    std::atomic_bool cancel{false};
    size_t total = 0, completed = 0;
    const auto result = RuleGenerator::VerifyCandidates(candidates, {service}, cancel,
        [&](size_t done, size_t count) { completed = done; total = count; });
    CheckAuto(!result.cancelled && total == 2 && completed == 2 && result.files.size() == 2 &&
              std::any_of(result.rules.begin(), result.rules.end(), [&](const Rule& rule) {
                  return EqualNoCase(rule.appPath, winget);
              }) && std::none_of(result.rules.begin(), result.rules.end(), [](const Rule& rule) {
                  return RulePresets::ExcludedFromGeneration(rule.appPath);
              }), "generation verified excluded files or omitted an allowed executable");

    RuleStore retained;
    Rule existing;
    existing.scope = RuleScope::App;
    existing.appPath = candidates.front();
    existing.action = RuleAction::Block;
    existing.enabled = false;
    const uint64_t existingId = retained.Add(existing);
    CheckAuto(RulePresets::ApplyGenerated(retained, result.rules) > 0 &&
              retained.Get(existingId, existing) && !existing.enabled &&
              existing.action == RuleAction::Block && existing.priority == 0 &&
              retained.ForApp(candidates.front()).size() == 1,
              "generation changed an existing rule for an excluded executable");

    std::vector<Rule> visualRules;
    for (const Rule& rule : result.rules)
        if (EqualNoCase(rule.appPath, visualStudio)) visualRules.push_back(rule);
    CheckAuto(visualRules.size() == 2 && std::all_of(visualRules.begin(), visualRules.end(),
        [](const Rule& rule) {
            return rule.scope == RuleScope::App && rule.action == RuleAction::Allow &&
                rule.proto == Proto::Tcp && rule.dir == Dir::Out &&
                rule.conds == (CondProto | CondDirection | CondRemotePort);
        }), "generation omitted Visual Studio templates or changed their restrictions");
    RuleStore store;
    CheckAuto(RulePresets::ApplyGenerated(store, visualRules) == 2 &&
              RulePresets::ApplyGenerated(store, visualRules) == 0 && store.Count() == 2,
              "Visual Studio generation did not retain both profiles or deduplicate repeats");
    for (uint16_t port : {uint16_t{80}, uint16_t{443}})
        CheckAuto(std::any_of(visualRules.begin(), visualRules.end(), [&](const Rule& rule) {
            return std::any_of(rule.remotePorts.begin(), rule.remotePorts.end(), [&](const PortItem& item) {
                return item.from == port && item.to == port;
            });
        }), "Visual Studio generation omitted a template port");
}

void GeneratedDefenderNis(const std::wstring& systemExe, const wchar_t* unsignedExe) {
    ServiceEntry entry;
    entry.name = L"WdNisSvc";
    ServiceEntry other;
    other.name = L"AnotherService";
    CheckAuto(RulePresets::MayUseService({}, entry.name) &&
              RulePresets::MayUseService(L"NisSrv.exe", entry.name) &&
              RulePresets::MayUseService(L"nissrv.EXE", L"wdnissvc") &&
              !RulePresets::MayUseService(L"other.exe", entry.name) &&
              !RulePresets::MayUseService(L"NisSrv.exe", other.name),
              "Defender NIS discovery missed or widened its executable/service pair");
    TempDirectory signedDir, unsignedDir;
    const std::wstring signedPath = signedDir.File(L"NisSrv.exe");
    const std::wstring unsignedPath = unsignedDir.File(L"NisSrv.exe");
    CheckAuto(CopyFileW(systemExe.c_str(), signedPath.c_str(), FALSE) &&
              CopyFileW(unsignedExe, unsignedPath.c_str(), FALSE),
              "cannot copy Defender NIS test executables");
    CheckAuto(RulePresets::Generate(signedPath, {}).empty() &&
              RulePresets::Generate(signedPath, {{other}}).empty(),
              "Defender NIS generation created a rule without its verified service");
    auto rules = RulePresets::Generate(signedPath, {{entry}, {entry}});
    CheckAuto(rules.size() == 1, "Defender NIS generation omitted or duplicated its rule");
    const Rule& rule = rules.front();
    CheckAuto(rule.scope == RuleScope::App && rule.appPath == signedPath &&
              rule.action == RuleAction::Allow && rule.proto == Proto::Tcp && rule.dir == Dir::Out &&
              rule.conds == (CondProto | CondDirection | CondService | CondRemotePort) &&
              rule.services.size() == 1 && rule.services[0].name == entry.name &&
              rule.remotePorts.size() == 2 && rule.remotePorts[0].from == 443 &&
              rule.remotePorts[0].to == 443 && rule.remotePorts[1].from == 80 &&
              rule.remotePorts[1].to == 80 && rule.localPorts.empty() &&
              rule.remoteAddrs.empty() && rule.localAddrs.empty() &&
              rule.interfaceName.empty() && rule.conditionFlags == 0,
              "Defender NIS generation widened its ports, scope or service restrictions");
    RuleStore store;
    CheckAuto(RulePresets::ApplyGenerated(store, rules) == 1 &&
              RulePresets::ApplyGenerated(store, rules) == 0 && store.Count() == 1,
              "repeat Defender NIS generation duplicated its rule");
    const std::vector<RuleGenerator::ServiceCandidate> services = {
        {entry, signedPath, {}}, {entry, unsignedPath, {}}
    };
    std::atomic_bool cancel{false};
    auto result = RuleGenerator::VerifyCandidates({signedPath, unsignedPath}, services, cancel, {});
    CheckAuto(!result.cancelled && result.files.size() == 1 && result.rules.size() == 3 &&
              std::count_if(result.rules.begin(), result.rules.end(), [&](const Rule& generated) {
                  return generated.scope == RuleScope::App && generated.appPath == signedPath &&
                      generated.conds == rule.conds && generated.services.size() == 1 &&
                      generated.services[0].name == entry.name;
              }) == 1 && std::none_of(result.rules.begin(), result.rules.end(), [&](const Rule& generated) {
                  return EqualNoCase(generated.appPath, unsignedPath);
              }), "Defender NIS generation accepted an unsigned executable or lost its trusted rule");
    result = RuleGenerator::VerifyCandidates({signedPath}, {}, cancel, {});
    CheckAuto(!result.cancelled && result.rules.size() == 2 &&
              std::all_of(result.rules.begin(), result.rules.end(), [](const Rule& generated) {
                  return generated.scope == RuleScope::PostApp;
              }), "Defender NIS candidate received a rule without verified service attribution");
}

void GeneratedDoSvc(const std::wstring& signedDll, const std::wstring& unsignedDll) {
    ServiceEntry entry;
    entry.name = L"DoSvc";
    const std::wstring host = SystemDirFile(L"svchost.exe");
    RuleGenerator::ServiceCandidate service{entry, host, signedDll};
    std::atomic_bool cancel{false};
    auto result = RuleGenerator::VerifyCandidates({host}, {service}, cancel, {});
    CheckAuto(!result.cancelled && result.files.size() == 2,
              "DoSvc host or DLL did not pass signature verification");
    std::vector<Rule> serviceRules;
    for (const Rule& rule : result.rules) {
        if (rule.scope != RuleScope::App) continue;
        CheckAuto(EqualNoCase(rule.appPath, host) && (rule.conds & CondService) &&
                  rule.services.size() == 1 && EqualNoCase(rule.services.front().name, L"DoSvc"),
                  "generated svchost rule was not limited to DoSvc");
        serviceRules.push_back(rule);
    }
    RuleStore store;
    CheckAuto(serviceRules.size() == 10 && RulePresets::ApplyGenerated(store, serviceRules) == 5 &&
              RulePresets::ApplyGenerated(store, serviceRules) == 0,
              "DoSvc templates were incomplete or generated duplicate rules");
    for (Dir direction : {Dir::Out, Dir::In}) {
        CheckAuto(std::any_of(serviceRules.begin(), serviceRules.end(), [&](const Rule& rule) {
            const auto& ports = direction == Dir::Out ? rule.remotePorts : rule.localPorts;
            return rule.dir == direction && rule.proto == Proto::Tcp &&
                   std::any_of(ports.begin(), ports.end(), [](const PortItem& port) {
                       return port.from == 7680 && port.to == 7680;
                   });
        }), "DoSvc template omitted a local peer direction");
    }
    result = {};
    service.dll = unsignedDll;
    result = RuleGenerator::VerifyCandidates({host}, {service}, cancel, {});
    CheckAuto(!result.cancelled && std::none_of(result.rules.begin(), result.rules.end(),
        [](const Rule& rule) { return rule.scope == RuleScope::App; }),
        "unsigned DoSvc DLL received rules");
}

void ServiceDllRegistry() {
    const std::wstring keyPath = L"Software\\FirewallX-ServiceDllTest-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    HKEY key = nullptr;
    DWORD disposition = 0;
    CheckAuto(RegCreateKeyExW(HKEY_CURRENT_USER, keyPath.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &key, &disposition) == ERROR_SUCCESS &&
              disposition == REG_CREATED_NEW_KEY, "cannot create test service key");
    struct Cleanup {
        HKEY key;
        std::wstring path;
        ~Cleanup() {
            RegCloseKey(key);
            RegDeleteTreeW(HKEY_CURRENT_USER, path.c_str());
        }
    } cleanup{key, keyPath};
    const auto write = [](HKEY target, DWORD type, const std::wstring& value) {
        return RegSetValueExW(target, L"ServiceDll", 0, type,
            reinterpret_cast<const BYTE*>(value.c_str()),
            static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    };
    CheckAuto(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, keyPath).empty(),
              "missing service DLL was not empty");
    CheckAuto(write(key, REG_EXPAND_SZ, L"%SystemRoot%\\System32\\dosvc.dll") &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, keyPath),
                          SystemDirFile(L"dosvc.dll")),
              "service DLL in the root key was not read and expanded");
    HKEY parameters = nullptr;
    CheckAuto(RegCreateKeyExW(key, L"Parameters", 0, nullptr, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &parameters, nullptr) == ERROR_SUCCESS,
              "cannot create test service parameters");
    const std::wstring configured = SystemDirFile(L"different.dll");
    CheckAuto(write(parameters, REG_SZ, configured) &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, keyPath), configured),
              "service parameters lost their existing priority");
    const DWORD invalid = 1;
    CheckAuto(RegSetValueExW(parameters, L"ServiceDll", 0, REG_DWORD,
                             reinterpret_cast<const BYTE*>(&invalid), sizeof(invalid)) == ERROR_SUCCESS &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, keyPath).empty() &&
              write(parameters, REG_SZ, L"") &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, keyPath).empty(),
              "invalid service parameters were replaced with a different DLL");
    CheckAuto(RegDeleteValueW(parameters, L"ServiceDll") == ERROR_SUCCESS &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, keyPath),
                          SystemDirFile(L"dosvc.dll")),
              "service DLL did not fall back to the root key");
    CheckAuto(RegDeleteValueW(key, L"ServiceDll") == ERROR_SUCCESS &&
              write(parameters, REG_SZ, configured) &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, keyPath), configured),
              "service DLL in parameters was not read");
    RegCloseKey(parameters);

    HKEY base = nullptr, instance = nullptr;
    CheckAuto(RegCreateKeyExW(key, L"WpnUserService", 0, nullptr, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &base, nullptr) == ERROR_SUCCESS &&
              RegCreateKeyExW(key, L"WpnUserService_53f14", 0, nullptr, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &instance, nullptr) == ERROR_SUCCESS,
              "cannot create test user service keys");
    const auto setType = [](HKEY target, DWORD type) {
        return RegSetValueExW(target, L"Type", 0, REG_DWORD,
            reinterpret_cast<const BYTE*>(&type), sizeof(type)) == ERROR_SUCCESS;
    };
    constexpr DWORD userShared = SERVICE_USER_SERVICE | SERVICE_WIN32_SHARE_PROCESS;
    constexpr DWORD userInstance = userShared | SERVICE_USERSERVICE_INSTANCE;
    const std::wstring instancePath = keyPath + L"\\WpnUserService_53f14";
    CheckAuto(setType(base, userShared) &&
              RegCreateKeyExW(base, L"Parameters", 0, nullptr, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &parameters, nullptr) == ERROR_SUCCESS &&
              write(parameters, REG_EXPAND_SZ, L"%SystemRoot%\\System32\\WpnUserService.dll"),
              "cannot configure test user service template");
    CheckAuto(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty(),
              "service without an instance type inherited another service DLL");
    CheckAuto(setType(instance, userInstance) &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath),
                          SystemDirFile(L"WpnUserService.dll")),
              "user service instance did not inherit its template DLL");
    HKEY instanceParameters = nullptr;
    CheckAuto(RegCreateKeyExW(instance, L"Parameters", 0, nullptr, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &instanceParameters, nullptr) == ERROR_SUCCESS &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath),
                          SystemDirFile(L"WpnUserService.dll")),
              "empty instance parameters prevented template DLL inheritance");
    CheckAuto(write(instance, REG_SZ, configured) &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath), configured) &&
              write(instanceParameters, REG_SZ, SystemDirFile(L"instance.dll")) &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath),
                          SystemDirFile(L"instance.dll")),
              "inherited DLL overrode the instance configuration");
    CheckAuto(write(instanceParameters, REG_SZ, L"") &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty() &&
              RegSetValueExW(instanceParameters, L"ServiceDll", 0, REG_DWORD,
                             reinterpret_cast<const BYTE*>(&invalid), sizeof(invalid)) == ERROR_SUCCESS &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty(),
              "invalid instance parameters fell back to another DLL");
    CheckAuto(RegDeleteValueW(instanceParameters, L"ServiceDll") == ERROR_SUCCESS &&
              write(instance, REG_SZ, L"") &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty() &&
              RegDeleteValueW(instance, L"ServiceDll") == ERROR_SUCCESS,
              "empty instance DLL fell back to its template");
    CheckAuto(setType(instance, userShared) &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty() &&
              setType(instance, SERVICE_USERSERVICE_INSTANCE | SERVICE_WIN32_SHARE_PROCESS) &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty() &&
              setType(instance, userInstance) && setType(base, SERVICE_WIN32_SHARE_PROCESS) &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty() &&
              setType(base, userInstance) &&
              RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath).empty(),
              "DLL inheritance accepted a non-user service or another instance as template");
    CheckAuto(setType(base, userShared) && RegDeleteValueW(parameters, L"ServiceDll") == ERROR_SUCCESS &&
              write(base, REG_SZ, configured) &&
              EqualNoCase(RuleGenerator::ReadServiceDll(HKEY_CURRENT_USER, instancePath), configured),
              "user service instance did not inherit the template root DLL");
    RegCloseKey(instanceParameters);
    RegCloseKey(parameters);
    RegCloseKey(instance);
    RegCloseKey(base);
}

void GeneratedOfficeAndFeedback(const std::wstring& systemExe, const wchar_t* unsignedExe) {
    TempDirectory dir;
    std::vector<std::wstring> paths;
    for (const wchar_t* name : {L"FeedbackHub.exe", L"MSPUB.EXE", L"POWERPNT.EXE", L"WINWORD.EXE"}) {
        const std::wstring path = dir.File(name);
        CheckAuto(CopyFileW(systemExe.c_str(), path.c_str(), FALSE), "cannot copy signed test executable");
        paths.push_back(path);
    }
    std::atomic_bool cancel{false};
    const auto result = RuleGenerator::VerifyCandidates(paths, {}, cancel, {});
    CheckAuto(!result.cancelled && result.files.size() == paths.size(),
              "generation did not verify the requested applications");
    for (const std::wstring& path : paths) {
        std::vector<const Rule*> rules;
        for (const Rule& rule : result.rules)
            if (EqualNoCase(rule.appPath, path)) rules.push_back(&rule);
        CheckAuto(rules.size() == 1 && rules.front()->scope == RuleScope::App &&
                  rules.front()->action == RuleAction::Allow && rules.front()->proto == Proto::Tcp &&
                  rules.front()->dir == Dir::Out &&
                  rules.front()->conds == (CondProto | CondDirection | CondRemotePort) &&
                  rules.front()->remotePorts.size() == 2 &&
                  std::any_of(rules.front()->remotePorts.begin(), rules.front()->remotePorts.end(),
                      [](const PortItem& port) { return port.from == 80 && port.to == 80; }) &&
                  std::any_of(rules.front()->remotePorts.begin(), rules.front()->remotePorts.end(),
                      [](const PortItem& port) { return port.from == 443 && port.to == 443; }),
                  "requested application did not receive its complete HTTP/HTTPS template");
    }
    RuleStore store;
    CheckAuto(RulePresets::ApplyGenerated(store, result.rules) == paths.size() + 2 &&
              RulePresets::ApplyGenerated(store, result.rules) == 0,
              "requested applications were not added without duplicates");

    TempDirectory unsignedDir;
    const std::wstring unsignedPath = unsignedDir.File(L"FeedbackHub.exe");
    CheckAuto(CopyFileW(unsignedExe, unsignedPath.c_str(), FALSE), "cannot copy unsigned test executable");
    const auto unsignedResult = RuleGenerator::VerifyCandidates({unsignedPath}, {}, cancel, {});
    CheckAuto(unsignedResult.files.empty() &&
              std::none_of(unsignedResult.rules.begin(), unsignedResult.rules.end(),
                  [&](const Rule& rule) { return EqualNoCase(rule.appPath, unsignedPath); }),
              "unsigned requested application received rules");
}

void GeneratedNewPrograms(const std::wstring& systemExe, const wchar_t* unsignedExe) {
    struct Program {
        const wchar_t* name;
        size_t ruleCount;
    };
    const Program programs[] = {
        {L"BackgroundDownload.exe", 1}, {L"Blend.exe", 1}, {L"PerfWatson2.exe", 1},
        {L"iTunes.exe", 4}, {L"Wireshark.exe", 1}, {L"SIHClient.exe", 1}, {L"taskhostw.exe", 2},
        {L"git-remote-https.exe", 4}, {L"steamservice.exe", 1}, {L"SearchHost.exe", 1},
        {L"SoftLandingTask.exe", 1}, {L"Y.Music.exe", 1},
        {L"XboxPcApp.exe", 1}, {L"XboxPcAppFT.exe", 1}, {L"Telegram.exe", 3},
        {L"Time.exe", 1}, {L"PAD.Console.Host.exe", 1}, {L"msedgewebview2.exe", 6},
        {L"AppInstaller.exe", 1}, {L"WhatsApp.Root.exe", 1},
        {L"AMPLibraryAgent.exe", 4}, {L"AppleMusic.exe", 2}
    };
    const std::wstring webviewPath = LR"(C:\Program Files (x86)\Microsoft\EdgeWebView\Application\157.0.4341.60\msedgewebview2.exe)";
    const auto webviewRules = RulePresets::Generate(webviewPath, {});
    CheckAuto(webviewRules.size() == 6 &&
              std::all_of(webviewRules.begin(), webviewRules.end(), [&](const Rule& rule) {
                  return rule.scope == RuleScope::App && rule.appPath == webviewPath;
              }), "WebView2 versioned path lost its complete application-scoped presets");
    TempDirectory signedDir, unsignedDir, excludedDir;
    std::vector<std::wstring> candidates;
    const auto executables = RulePresets::Executables();
    size_t expectedRules = 2; // Два независимых от приложений правила IGMP.
    for (const Program& program : programs) {
        CheckAuto(std::count_if(executables.begin(), executables.end(), [&](const std::wstring& name) {
            return EqualNoCase(name, program.name);
        }) == 1, "new program is absent from the executable list or duplicated");
        const std::wstring signedPath = signedDir.File(program.name);
        const std::wstring unsignedPath = unsignedDir.File(program.name);
        CheckAuto(CopyFileW(systemExe.c_str(), signedPath.c_str(), FALSE) &&
                  CopyFileW(unsignedExe, unsignedPath.c_str(), FALSE),
                  "cannot copy new program test executables");
        candidates.push_back(signedPath);
        candidates.push_back(unsignedPath);
        expectedRules += program.ruleCount;
    }
    for (const wchar_t* name : {L"curl.exe", L"wget.exe", L"pwsh.exe", L"powershell.exe",
                                L"python.exe", L"python3.exe", L"perl.exe"}) {
        const std::wstring path = excludedDir.File(name);
        CheckAuto(CopyFileW(systemExe.c_str(), path.c_str(), FALSE),
                  "cannot copy excluded test executable");
        candidates.push_back(path);
    }

    std::atomic_bool cancel{false};
    size_t completed = 0, total = 0;
    const auto result = RuleGenerator::VerifyCandidates(candidates, {}, cancel,
        [&](size_t done, size_t count) { completed = done; total = count; });
    CheckAuto(!result.cancelled && total == std::size(programs) * 2 && completed == total &&
              result.files.size() == std::size(programs) && result.rules.size() == expectedRules,
              "generation verified excluded programs or accepted an unsigned program");
    for (const Program& program : programs) {
        const std::wstring signedPath = signedDir.File(program.name);
        const std::wstring unsignedPath = unsignedDir.File(program.name);
        std::vector<const Rule*> rules;
        for (const Rule& rule : result.rules) {
            CheckAuto(!EqualNoCase(rule.appPath, unsignedPath) &&
                      !RulePresets::ExcludedFromGeneration(rule.appPath),
                      "unsigned or excluded program received a rule");
            if (EqualNoCase(rule.appPath, signedPath)) rules.push_back(&rule);
        }
        CheckAuto(rules.size() == program.ruleCount &&
                  std::all_of(rules.begin(), rules.end(), [](const Rule* rule) {
                      return rule->scope == RuleScope::App && rule->action == RuleAction::Allow;
                  }), "new program did not receive its complete template");
        if (EqualNoCase(program.name, L"msedgewebview2.exe")) {
            CheckAuto(std::count_if(rules.begin(), rules.end(), [](const Rule* rule) {
                return rule->proto == Proto::Udp && rule->dir == Dir::Out &&
                    rule->conds == (CondProto | CondDirection | CondRemotePort) &&
                    rule->remotePorts.size() == 1 && rule->remotePorts[0].from == 3478 &&
                    rule->remotePorts[0].to == 3478 && rule->localPorts.empty() &&
                    rule->remoteAddrs.empty() && rule->localAddrs.empty();
            }) == 1, "WebView2 generation omitted or widened the STUN rule");
            CheckAuto(std::count_if(rules.begin(), rules.end(), [](const Rule* rule) {
                return rule->proto == Proto::Tcp && rule->dir == Dir::Out &&
                    rule->conds == (CondProto | CondDirection | CondRemotePort) &&
                    rule->remotePorts.size() == 1 && rule->remotePorts[0].from == 5222 &&
                    rule->remotePorts[0].to == 5222 && rule->localPorts.empty() &&
                    rule->remoteAddrs.empty() && rule->localAddrs.empty();
            }) == 1, "WebView2 generation omitted or widened the XMPP rule");
            continue;
        }
        if (EqualNoCase(program.name, L"Telegram.exe") || EqualNoCase(program.name, L"WhatsApp.Root.exe")) {
            CheckAuto(std::any_of(rules.begin(), rules.end(), [](const Rule* rule) {
                return rule->proto == Proto::Tcp && std::any_of(rule->remotePorts.begin(),
                    rule->remotePorts.end(), [](const PortItem& port) {
                        return port.from == 5222 && port.to == 5222;
                    });
            }), "messenger generation omitted its TCP 5222 port");
        }
        for (uint16_t port : {uint16_t{80}, uint16_t{443}}) {
            CheckAuto(std::any_of(rules.begin(), rules.end(), [&](const Rule* rule) {
                return rule->proto == Proto::Tcp && rule->dir == Dir::Out &&
                    rule->conds == (CondProto | CondDirection | CondRemotePort) &&
                    std::any_of(rule->remotePorts.begin(), rule->remotePorts.end(), [&](const PortItem& item) {
                        return item.from == port && item.to == port;
                    });
            }), "new program template omitted HTTP or HTTPS");
        }
        if (EqualNoCase(program.name, L"git-remote-https.exe")) {
            IpAddr loopback;
            CheckAuto(ParseIpAddr(L"127.0.0.1", loopback), "cannot parse Git loopback address");
            CheckAuto(std::count_if(rules.begin(), rules.end(), [&](const Rule* rule) {
                return rule->proto == Proto::Tcp && rule->dir == Dir::Unknown &&
                    rule->conds == (CondProto | CondRemoteAddr | CondLocalAddr) &&
                    rule->remoteAddrs.size() == 1 && rule->remoteAddrs[0].addr == loopback &&
                    rule->remoteAddrs[0].prefix == -1 && rule->localAddrs.size() == 1 &&
                    rule->localAddrs[0].addr == loopback && rule->localAddrs[0].prefix == -1 &&
                    rule->remotePorts.empty() && rule->localPorts.empty();
            }) == 1, "Git HTTPS generation omitted or duplicated the exact loopback rule");
        }
        if (EqualNoCase(program.name, L"AMPLibraryAgent.exe"))
            CheckAuto(std::any_of(rules.begin(), rules.end(), [](const Rule* rule) {
                return rule->proto == Proto::Tcp && rule->dir == Dir::Out &&
                    std::any_of(rule->remotePorts.begin(), rule->remotePorts.end(), [](const PortItem& port) {
                        return port.from == 5223 && port.to == 5223;
                    });
            }), "Apple library agent generation omitted TCP 5223");
        if (EqualNoCase(program.name, L"iTunes.exe") || EqualNoCase(program.name, L"AMPLibraryAgent.exe") ||
            EqualNoCase(program.name, L"AppleMusic.exe")) {
            IpAddr loopback;
            CheckAuto(ParseIpAddr(L"127.0.0.1", loopback), "cannot parse loopback address");
            for (Proto proto : {Proto::Tcp, Proto::Udp}) {
                if (EqualNoCase(program.name, L"AppleMusic.exe") && proto == Proto::Tcp) continue;
                CheckAuto(std::any_of(rules.begin(), rules.end(), [&](const Rule* rule) {
                    return rule->proto == proto && rule->dir == Dir::Unknown &&
                        rule->conds == (CondProto | CondRemoteAddr | CondLocalAddr) &&
                        rule->remoteAddrs.size() == 1 && rule->remoteAddrs[0].addr == loopback &&
                        rule->localAddrs.size() == 1 && rule->localAddrs[0].addr == loopback;
                }), "Apple audio generation omitted a restricted loopback rule");
            }
            if (EqualNoCase(program.name, L"AppleMusic.exe")) continue;
            CheckAuto(std::any_of(rules.begin(), rules.end(), [](const Rule* rule) {
                return rule->proto == Proto::Udp && rule->dir == Dir::Unknown &&
                    rule->conds == (CondProto | CondRemotePort | CondLocalPort) &&
                    rule->remotePorts.size() == 1 && rule->remotePorts[0].from == 5353 &&
                    rule->remotePorts[0].to == 5353 && rule->localPorts.size() == 1 &&
                    rule->localPorts[0].from == 5353 && rule->localPorts[0].to == 5353;
            }), "Apple audio generation omitted the mDNS rule");
        }
    }
    RuleStore store;
    CheckAuto(RulePresets::ApplyGenerated(store, result.rules) == expectedRules &&
              RulePresets::ApplyGenerated(store, result.rules) == 0 && store.Count() == expectedRules,
              "new program rules were duplicated on repeated generation");
}

void GenerationDiscovery() {
    std::atomic_bool cancel{false};
    size_t discovered = 0;
    const auto result = RuleGenerator::Scan(cancel, [&](size_t completed, size_t total) {
        CheckAuto(completed == 0, "discovery did not report the initial progress");
        discovered = total;
        cancel.store(true);
    });
    CheckAuto(discovered > 0 && result.cancelled && result.rules.empty() && result.files.empty(),
              "system-path discovery or early cancellation failed");
}

RuleGenerator::Result CompleteImmediately(const std::atomic_bool&,
                                           const RuleGenerator::Progress& progress) {
    progress(1, 1);
    return {};
}

RuleGenerator::Result FailGeneration(const std::atomic_bool&, const RuleGenerator::Progress&) {
    throw 1;
}

struct GenerationDialogProbe {
    unsigned visibleButtons = 0;
    bool sawCancel = false;
    bool inspected = false;
    bool stayedOpen = false;
    bool cancelDisabled = false;
    HWND cancelButton = nullptr;
};

enum class GenerationCancel { Button, TitleBar, CloseMessage };
GenerationDialogProbe generationDialogProbe;
HANDLE generationDialogRelease = nullptr;
DWORD generationDialogWait = WAIT_FAILED;
GenerationCancel generationCancel = GenerationCancel::Button;
constexpr WPARAM kInspectGenerationDialog = 0x4658;

RuleGenerator::Result AwaitCancel(const std::atomic_bool& cancel,
                                 const RuleGenerator::Progress&) {
    generationDialogWait = WaitForSingleObject(generationDialogRelease, 5000);
    RuleGenerator::Result result;
    result.cancelled = cancel.load(std::memory_order_relaxed);
    return result;
}

BOOL CALLBACK CountGenerationButtons(HWND control, LPARAM data) {
    auto& probe = *reinterpret_cast<GenerationDialogProbe*>(data);
    wchar_t name[32]{};
    if (GetClassNameW(control, name, static_cast<int>(std::size(name))) &&
        lstrcmpiW(name, L"Button") == 0 && IsWindowVisible(control)) {
        wchar_t text[256]{};
        GetWindowTextW(control, text, static_cast<int>(std::size(text)));
        ++probe.visibleButtons;
        if (LoadStringRes(IDS_BTN_CANCEL) == text) {
            probe.sawCancel = true;
            probe.cancelButton = control;
        }
    }
    return TRUE;
}

LRESULT CALLBACK CancelGenerationOnShow(int code, WPARAM wp, LPARAM lp) {
    if (code >= 0) {
        const auto* message = reinterpret_cast<const CWPSTRUCT*>(lp);
        if (message->message == WM_SHOWWINDOW && message->wParam) {
            wchar_t title[256]{};
            GetWindowTextW(message->hwnd, title, static_cast<int>(std::size(title)));
            if (LoadStringRes(IDS_RULE_GENERATE) == title)
                PostMessageW(message->hwnd, WM_NULL, kInspectGenerationDialog, 0);
        }
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

LRESULT CALLBACK InspectGenerationDialog(int code, WPARAM wp, LPARAM lp) {
    if (code >= 0 && wp == PM_REMOVE) {
        const auto* message = reinterpret_cast<const MSG*>(lp);
        if (message->message == WM_NULL && message->wParam == kInspectGenerationDialog &&
            !generationDialogProbe.inspected) {
            auto& probe = generationDialogProbe;
            probe.inspected = true;
            EnumChildWindows(message->hwnd, CountGenerationButtons, reinterpret_cast<LPARAM>(&probe));
            if (generationCancel == GenerationCancel::TitleBar)
                SendMessageW(message->hwnd, WM_SYSCOMMAND, SC_CLOSE, 0);
            else if (generationCancel == GenerationCancel::CloseMessage)
                SendMessageW(message->hwnd, WM_CLOSE, 0, 0);
            else
                SendMessageW(message->hwnd, TDM_CLICK_BUTTON, IDCANCEL, 0);
            probe.stayedOpen = IsWindow(message->hwnd) != FALSE;
            probe.cancelDisabled = probe.cancelButton && !IsWindowEnabled(probe.cancelButton);
            SetEvent(generationDialogRelease);
        }
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

void GenerationDialog() {
    RuleGenerationProgress complete;
    complete.scan = CompleteImmediately;
    complete.Show(nullptr, GetModuleHandleW(nullptr));
    CheckAuto(!complete.failed && !complete.cancel.load(), "completed progress dialog failed");

    RuleGenerationProgress failure;
    failure.scan = FailGeneration;
    failure.Show(nullptr, GetModuleHandleW(nullptr));
    CheckAuto(failure.failed && !failure.cancel.load(), "failed progress dialog did not close");

    for (GenerationCancel action : {GenerationCancel::Button, GenerationCancel::TitleBar,
                                    GenerationCancel::CloseMessage}) {
        generationDialogProbe = {};
        generationDialogWait = WAIT_FAILED;
        generationCancel = action;
        generationDialogRelease = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CheckAuto(generationDialogRelease != nullptr, "cannot create progress dialog event");
        HHOOK inspect = SetWindowsHookExW(WH_GETMESSAGE, InspectGenerationDialog, nullptr,
                                          GetCurrentThreadId());
        HHOOK hook = SetWindowsHookExW(WH_CALLWNDPROC, CancelGenerationOnShow, nullptr,
                                       GetCurrentThreadId());
        CheckAuto(inspect != nullptr && hook != nullptr, "cannot hook progress dialog");
        RuleGenerationProgress cancelled;
        cancelled.scan = AwaitCancel;
        cancelled.Show(nullptr, GetModuleHandleW(nullptr));
        UnhookWindowsHookEx(hook);
        UnhookWindowsHookEx(inspect);
        CloseHandle(generationDialogRelease);
        generationDialogRelease = nullptr;
        CheckAuto(generationDialogProbe.inspected, "progress dialog was not inspected");
        if (generationDialogProbe.visibleButtons != 1 || !generationDialogProbe.sawCancel)
            std::cerr << "visible buttons=" << generationDialogProbe.visibleButtons
                      << ", cancel=" << generationDialogProbe.sawCancel << '\n';
        CheckAuto(generationDialogProbe.visibleButtons == 1 && generationDialogProbe.sawCancel,
                  "progress dialog did not show exactly one Cancel button");
        if (!generationDialogProbe.stayedOpen || !generationDialogProbe.cancelDisabled)
            std::cerr << "action=" << static_cast<int>(action) << ", stayed=" << generationDialogProbe.stayedOpen
                      << ", disabled=" << generationDialogProbe.cancelDisabled
                      << ", cancelled=" << cancelled.cancel.load() << '\n';
        CheckAuto(generationDialogProbe.stayedOpen, "progress dialog closed before the worker finished");
        CheckAuto(generationDialogProbe.cancelDisabled, "Cancel button stayed enabled after cancellation");
        CheckAuto(generationDialogWait == WAIT_OBJECT_0 && !cancelled.failed &&
                  cancelled.cancel.load() && cancelled.result.cancelled,
                  "progress dialog did not cancel the worker");
    }
}

void TestTemplateErrorResources() {
    const UiLang previous = CurrentUiLang();
    size_t count = 0;
    const UiLangInfo* languages = UiLangs(count);
    const HMODULE module = GetModuleHandleW(nullptr);
    constexpr UINT id = IDS_TEMPLATE_LOAD_ERROR_FMT;
    const std::wstring file = L"C:\\templates\\ошибка%u.ini";
    const std::wstring reason = FormatWinError(ERROR_BAD_FORMAT);
    for (size_t i = 0; i < count; ++i) {
        // Проверяем все ресурсы напрямую, чтобы fallback не скрыл пропуск перевода.
        const HRSRC resource = FindResourceExW(module, RT_STRING,
            MAKEINTRESOURCEW(id / 16 + 1), languages[i].winLangId);
        CheckAuto(resource != nullptr, "missing template error resource block");
        const HGLOBAL block = LoadResource(module, resource);
        const auto* data = static_cast<const wchar_t*>(LockResource(block));
        CheckAuto(data != nullptr, "cannot read template error resource block");
        const size_t size = SizeofResource(module, resource) / sizeof(wchar_t);
        size_t offset = 0;
        for (UINT index = 0; index < id % 16; ++index) {
            CheckAuto(offset < size && data[offset] < size - offset, "invalid template error resource block");
            offset += 1 + data[offset];
        }
        CheckAuto(offset < size && data[offset] > 0 && data[offset] < size - offset,
                  "missing template error translation");
        const std::wstring format(data + offset + 1, data[offset]);
        const size_t path = format.find(L"%s");
        const size_t code = format.find(L"%u", path + 2);
        const size_t error = format.find(L"%s", code + 2);
        CheckAuto(path != std::wstring::npos && code != std::wstring::npos &&
                  error != std::wstring::npos && std::count(format.begin(), format.end(), L'%') == 3,
                  "template error translation changed the path/code/reason placeholders");
        SetUiLang(languages[i].lang);
        CheckAuto(LoadStringResFmt(id, file.c_str(), static_cast<unsigned>(ERROR_BAD_FORMAT), reason.c_str()) ==
                  format.substr(0, path) + file + format.substr(path + 2, code - path - 2) +
                  std::to_wstring(ERROR_BAD_FORMAT) + format.substr(code + 2, error - code - 2) +
                  reason + format.substr(error + 2), "template error formatting lost its locale or context");
    }
    SetUiLang(previous);
}

void TestDiscoverySearchPatterns() {
    using enum RulePresets::SearchRoot;
    constexpr uint32_t c = 1u << 2, d = 1u << 3, e = 1u << 4, n = 1u << 13, z = 1u << 25;
    const std::vector<std::wstring> programFiles{L"C:\\Program Files", L"C:\\Program Files (x86)"};
    const auto patterns = [&](RulePresets::SearchLocation location, const std::vector<std::wstring>& roots) {
        return RuleGeneratorProbe::SearchPatterns(location, roots, c, c | d | e, c | d);
    };
    CheckAuto(patterns({ProgramFiles, L"Vendor\\app.exe"}, programFiles) ==
              std::vector<std::wstring>{L"C:\\Program Files\\Vendor\\app.exe",
                                        L"C:\\Program Files (x86)\\Vendor\\app.exe"},
              "default discovery no longer stays on the Windows drive");
    CheckAuto(patterns({ProgramFiles, L"Vendor\\app.exe", d}, programFiles) ==
              std::vector<std::wstring>{L"D:\\Program Files\\Vendor\\app.exe",
                                        L"D:\\Program Files (x86)\\Vendor\\app.exe"},
              "explicit drive did not receive normal and x86 installation paths");
    CheckAuto(patterns({ProgramFiles, L"app.exe"}, {L"D:\\Programs"}).empty() &&
              patterns({ProgramFiles, L"app.exe", RulePresets::SearchSystemDrive | d}, {L"D:\\Programs"}) ==
              std::vector<std::wstring>{L"D:\\Programs\\app.exe"},
              "merged discovery selections invented an installation path on the system drive");
    CheckAuto(patterns({ProgramFiles, L"Vendor\\app.exe", RulePresets::SearchFixedDrives}, programFiles).size() == 4,
              "fixed drive discovery omitted a disk or included removable media");
    CheckAuto(patterns({DriveRoot, L"Apps\\*\\app.exe", RulePresets::SearchSystemDrive | d | e}, {L"A:\\"}) ==
              std::vector<std::wstring>{L"C:\\Apps\\*\\app.exe", L"D:\\Apps\\*\\app.exe", L"E:\\Apps\\*\\app.exe"},
              "mixed drive selection lost the system drive or explicit removable drive");
    CheckAuto(patterns({DriveRoot, L"app.exe", RulePresets::SearchFixedDrives}, {L"A:\\"}) ==
              std::vector<std::wstring>{L"C:\\app.exe", L"D:\\app.exe"},
              "fixed drive selection scanned removable media");
    CheckAuto(patterns({DriveRoot, L"app.exe", n | z}, {L"A:\\"}).empty(),
              "discovery included a network or missing drive");
    for (const auto root : {LocalAppData, RoamingAppData, UserProfile, Public, Desktop, Documents, Downloads, Windows}) {
        CheckAuto(patterns({root, L"Portable\\app.exe", RulePresets::SearchFixedDrives}, {L"D:\\Moved"}) ==
                  std::vector<std::wstring>{L"D:\\Moved\\Portable\\app.exe"},
                  "known folder was not resolved at its actual location or was mirrored to another disk");
        CheckAuto(patterns({root, L"app.exe"}, {L"D:\\Moved"}).empty(),
                  "default discovery read a redirected folder on another drive");
    }
    for (const auto root : {CommonProgramFiles, ProgramData}) {
        CheckAuto(patterns({root, L"Vendor\\app.exe", d}, {L"C:\\Shared"}) ==
                  std::vector<std::wstring>{L"D:\\Shared\\Vendor\\app.exe"},
                  "shared installation root was not mirrored to the selected drive");
    }
    CheckAuto(patterns({ProgramFiles, L"app.exe", c},
              {L"C:/Programs/", L"c:\\programs", L"", L"\\\\server\\share", L"C:relative"}) ==
              std::vector<std::wstring>{L"C:\\Programs\\app.exe"},
              "discovery duplicated a root or accepted a network or relative folder");
}

void TestExternalPresetCatalog() {
    TestDiscoverySearchPatterns();
    TestTemplateErrorResources();
    TempDirectory dir;
    const std::wstring file = dir.File(L"preset.ini");
    const std::wstring second = dir.File(L"second.INI");
    const auto write = [&](const std::wstring& path, const std::wstring& text, unsigned encoding = 0) {
        std::string bytes;
        if (encoding < 2) {
            bytes = WideToUtf8(text);
            if (encoding == 1) bytes.insert(0, "\xef\xbb\xbf");
        } else {
            bytes = encoding == 2 ? "\xff\xfe" : "\xfe\xff";
            for (wchar_t c : text) {
                const char low = static_cast<char>(c & 255);
                const char high = static_cast<char>(c >> 8);
                bytes += encoding == 2 ? low : high;
                bytes += encoding == 2 ? high : low;
            }
        }
        HANDLE output = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                     FILE_ATTRIBUTE_NORMAL, nullptr);
        CheckAuto(output != INVALID_HANDLE_VALUE, "cannot write template fixture");
        DWORD written = 0;
        const bool ok = WriteFile(output, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
                        written == bytes.size();
        CloseHandle(output);
        CheckAuto(ok, "incomplete template fixture write");
    };
    auto replace = [](std::wstring text, std::wstring_view from, std::wstring_view to) {
        const size_t position = text.find(from);
        CheckAuto(position != std::wstring::npos, "invalid replacement in template fixture");
        text.replace(position, from.size(), to);
        return text;
    };
    const std::wstring sample =
        L"[Template]\nId=custom\nOrder=20\nHost=app\nExecutables=external-only.exe\n"
        L"NameFormat=fmt\nGenerate=1\nRules=1\n"
        L"[Discovery]\nProgramFiles=Example\\external-only.exe\n"
        L"[Rule.1]\nName=caption\nProtocol=17\nDirection=out\nAction=block\n"
        L"RemotePorts=12345-12346\nRemoteAddresses=198.51.100.0/24\n"
        L"LocalAddresses=192.0.2.1\nInterface=Example interface\nConditionFlags=17\n"
        L"[Strings.0409]\ncustom=First title\ncaption=Local rule\nfmt=%s :: %s\nunused=Unused English payload\n"
        L"[Strings.0419]\ncustom=Первый шаблон\ncaption=Локальное правило\nfmt=%s / %s\nunused=Неиспользуемый русский текст\n";
    const UiLang previous = CurrentUiLang();
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS && RulePresets::Executables().empty() &&
              RulePresets::GenerateSystem().empty(), "empty folder retained built-in presets");
    CheckAuto(RulePresets::Load(dir.File(L"missing")) == ERROR_SUCCESS && RulePresets::Executables().empty(),
              "missing folder retained built-in presets");
    for (unsigned encoding = 0; encoding != 4; ++encoding) {
        write(file, sample, encoding);
        SetUiLang(UiLang::English);
        std::wstring badFile;
        CheckAuto(RulePresets::Load(dir.path, &badFile) == ERROR_SUCCESS && badFile.empty(),
                  "template encoding could not be loaded");
        const auto english = PresetCatalogProbe::Inspect();
        CheckAuto(english.presets == 1 && english.rules == 1 && english.ruleReferences == 1 &&
                  english.localizedStrings == 3 && english.uniqueLocalizedStrings == 3 &&
                  !PresetCatalogProbe::ContainsText(L"Первый шаблон") &&
                  !PresetCatalogProbe::ContainsText(L"Unused English payload") &&
                  !PresetCatalogProbe::ContainsText(L"Неиспользуемый русский текст"),
                  "unselected language or unused strings remained in the catalog");
        const auto rules = RulePresets::Generate(L"C:\\Example\\external-only.exe", {});
        CheckAuto(rules.size() == 1 && rules[0].name == L"First title :: Local rule" &&
                  rules[0].action == RuleAction::Block && rules[0].proto == Proto::Udp &&
                  rules[0].remotePorts.size() == 1 && rules[0].remotePorts[0].from == 12345 &&
                  rules[0].remotePorts[0].to == 12346 && rules[0].remoteAddrs.size() == 1 &&
                  rules[0].remoteAddrs[0].prefix == 24 && rules[0].localAddrs.size() == 1 &&
                  rules[0].interfaceName == L"Example interface" && rules[0].conditionFlags == 17,
                  "external-only rule data was changed or omitted");
        const auto locations = RulePresets::SearchLocations();
        CheckAuto(locations.size() == 1 && locations[0].root == RulePresets::SearchRoot::ProgramFiles &&
                  locations[0].pattern == L"Example\\external-only.exe" &&
                  locations[0].drives == RulePresets::SearchSystemDrive,
                  "external discovery pattern or default drive selection was omitted");
        SetUiLang(UiLang::Russian);
        CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS && english.lifetime.expired() &&
                  !PresetCatalogProbe::ContainsText(L"First title") &&
                  !PresetCatalogProbe::ContainsText(L"Local rule"),
                  "language reload retained the previous catalog or language");
        const auto russian = PresetCatalogProbe::Inspect();
        CheckAuto(RulePresets::Generate(L"C:\\Example\\external-only.exe", {})[0].name ==
                  L"Первый шаблон / Локальное правило", "template translation did not follow language selection");
        SetUiLang(UiLang::Japanese);
        CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS && russian.lifetime.expired() &&
                  !PresetCatalogProbe::ContainsText(L"Первый шаблон"),
                  "fallback retained an unnecessary language");
        CheckAuto(RulePresets::Generate(L"C:\\Example\\external-only.exe", {})[0].name ==
                  L"First title :: Local rule", "template-local English fallback failed");
    }
    const auto beforeDirectoryError = PresetCatalogProbe::Inspect();
    std::wstring directoryError;
    const std::wstring invalidDirectory = dir.File(L"invalid<directory");
    CheckAuto(RulePresets::Load(invalidDirectory, &directoryError) != ERROR_SUCCESS &&
              directoryError == invalidDirectory && !beforeDirectoryError.lifetime.expired(),
              "directory enumeration error lost its path or replaced the catalog");
    // Для каждой строки выбирается свой fallback, а не целая языковая секция.
    SetUiLang(UiLang::Russian);
    for (const auto missing : {L"unused_caption=Локальное правило", L"caption="}) {
        write(file, replace(sample, L"caption=Локальное правило", missing));
        CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS &&
                  RulePresets::Generate(L"C:\\Example\\external-only.exe", {})[0].name ==
                  L"Первый шаблон / Local rule" && !PresetCatalogProbe::ContainsText(L"First title"),
                  "missing or empty translation did not use the per-key English fallback");
    }
    auto withoutEnglish = sample;
    const size_t englishStart = withoutEnglish.find(L"[Strings.0409]");
    withoutEnglish.erase(englishStart, withoutEnglish.find(L"[Strings.0419]") - englishStart);
    write(file, withoutEnglish);
    SetUiLang(UiLang::Japanese);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS &&
              RulePresets::Generate(L"C:\\Example\\external-only.exe", {})[0].name ==
              L"Первый шаблон / Локальное правило",
              "fallback without English did not select the first available translation");

    // Перечитываются и переводы, и условия шаблона; готовые копии правил не меняются.
    write(file, sample);
    SetUiLang(UiLang::English);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "cannot load reread fixture");
    const auto originalRules = RulePresets::Generate(L"C:\\Example\\external-only.exe", {});
    write(file, replace(replace(sample, L"Первый шаблон", L"Изменённый шаблон"),
                        L"RemotePorts=12345-12346", L"RemotePorts=23456"));
    SetUiLang(UiLang::Russian);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "cannot reread changed template");
    const auto changedRules = RulePresets::Generate(L"C:\\Example\\external-only.exe", {});
    CheckAuto(changedRules[0].name == L"Изменённый шаблон / Локальное правило" &&
              changedRules[0].remotePorts[0].from == 23456 &&
              originalRules[0].name == L"First title :: Local rule" &&
              originalRules[0].remotePorts[0].from == 12345,
              "language reload did not reread the template or changed an existing rule copy");
    write(file, sample);
    SetUiLang(UiLang::English);

    // Одинаковые ключи перевода из второго файла не подменяют первый шаблон.
    auto alternate = replace(sample, L"First title", L"Second title");
    alternate = replace(alternate, L"Order=20", L"Order=10");
    write(second, alternate);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "two independent templates could not be loaded");
    SetUiLang(UiLang::English);
    auto rules = RulePresets::Generate(L"C:\\Example\\external-only.exe", {});
    CheckAuto(rules.size() == 2 && rules[0].name == L"Second title :: Local rule" &&
              rules[1].name == L"First title :: Local rule", "template-local strings or ordering were lost");
    const auto shared = PresetCatalogProbe::Inspect();
    CheckAuto(shared.presets == 2 && shared.rules == 1 && shared.ruleReferences == 2 &&
              shared.localizedStrings == 6 && shared.uniqueLocalizedStrings == 4 && shared.locations == 1,
              "identical network conditions, translations or discovery paths were duplicated");
    write(second, replace(alternate, L"Action=block", L"Action=invalid"));
    std::wstring badFile;
    CheckAuto(RulePresets::Load(dir.path, &badFile) == ERROR_BAD_FORMAT && badFile == second &&
              !shared.lifetime.expired() && RulePresets::Generate(L"C:\\Example\\external-only.exe", {}).size() == 2,
              "invalid file published a partial catalog or lost its filename");
    CheckAuto(DeleteFileW(second.c_str()), "cannot remove invalid fixture");
    // Читатель может закончить работу со старым снимком после замены каталога.
    auto reader = shared.lifetime.lock();
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS && !shared.lifetime.expired(),
              "catalog was destroyed while a reader still owned it");
    reader.reset();
    CheckAuto(shared.lifetime.expired(), "old catalog survived its final reader");
    const auto baseline = PresetCatalogProbe::Inspect();
    for (unsigned reload = 0; reload != 8; ++reload) {
        const auto previousCatalog = PresetCatalogProbe::Inspect();
        CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS && previousCatalog.lifetime.expired(),
                  "successful reload retained an old catalog");
        const auto currentCatalog = PresetCatalogProbe::Inspect();
        CheckAuto(currentCatalog.texts == baseline.texts &&
                  currentCatalog.textCharacters == baseline.textCharacters &&
                  currentCatalog.rules == baseline.rules && currentCatalog.locations == baseline.locations,
                  "repeated loading accumulated template data");
    }
    // Настройки дисков принадлежат путям своего INI; одинаковые пути объединяют маски.
    auto discovery = replace(sample, L"[Discovery]\n", L"[Discovery]\nDrives=system;fixed;c:;D:;d:\n");
    const std::pair<const wchar_t*, RulePresets::SearchRoot> extraRoots[] = {
        {L"CommonProgramFiles", RulePresets::SearchRoot::CommonProgramFiles},
        {L"LocalAppData", RulePresets::SearchRoot::LocalAppData},
        {L"RoamingAppData", RulePresets::SearchRoot::RoamingAppData},
        {L"ProgramData", RulePresets::SearchRoot::ProgramData},
        {L"Windows", RulePresets::SearchRoot::Windows},
        {L"UserProfile", RulePresets::SearchRoot::UserProfile},
        {L"Public", RulePresets::SearchRoot::Public},
        {L"Desktop", RulePresets::SearchRoot::Desktop},
        {L"Documents", RulePresets::SearchRoot::Documents},
        {L"Downloads", RulePresets::SearchRoot::Downloads},
        {L"DriveRoot", RulePresets::SearchRoot::DriveRoot}
    };
    std::wstring searchFields;
    for (const auto& [key, root] : extraRoots)
        searchFields += std::wstring(key) + L"=Portable/app.exe\n";
    discovery = replace(discovery, L"[Rule.1]", searchFields + L"[Rule.1]");
    write(file, discovery);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "new discovery roots were rejected");
    const auto discoveredLocations = RulePresets::SearchLocations();
    CheckAuto(discoveredLocations.size() == std::size(extraRoots) + 1 &&
              std::all_of(discoveredLocations.begin(), discoveredLocations.end(), [](const auto& location) {
                  return location.drives == (RulePresets::SearchSystemDrive | RulePresets::SearchFixedDrives |
                                             (1u << 2) | (1u << 3));
              }), "per-file drive selection was not parsed or duplicated");
    for (const auto& [key, root] : extraRoots)
        CheckAuto(std::any_of(discoveredLocations.begin(), discoveredLocations.end(), [&](const auto& location) {
            return location.root == root && location.pattern == L"Portable\\app.exe";
        }), "new discovery root or normalized path was omitted");
    write(file, replace(sample, L"[Discovery]\n", L"[Discovery]\nDrives=D:\n"));
    write(second, sample);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "cannot merge drive selections");
    auto mergedLocations = RulePresets::SearchLocations();
    CheckAuto(mergedLocations.size() == 1 &&
              mergedLocations[0].drives == (RulePresets::SearchSystemDrive | (1u << 3)),
              "identical discovery paths retained duplicate strings or lost drive selections");
    write(second, replace(sample, L"ProgramFiles=Example", L"Downloads=Example"));
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "independent discovery roots were rejected");
    mergedLocations = RulePresets::SearchLocations();
    CheckAuto(mergedLocations.size() == 2 &&
              std::any_of(mergedLocations.begin(), mergedLocations.end(), [](const auto& location) {
                  return location.root == RulePresets::SearchRoot::Downloads &&
                         location.drives == RulePresets::SearchSystemDrive;
              }), "drive selection from another INI leaked to an unrelated path");
    CheckAuto(DeleteFileW(second.c_str()), "cannot remove discovery fixture");
    write(file, replace(discovery, L"Generate=1", L"Generate=0"));
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS && RulePresets::SearchLocations().empty(),
              "generation-disabled template retained discovery paths");
    write(file, sample);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "cannot restore discovery baseline");
    const auto retainedDiscovery = PresetCatalogProbe::Inspect();
    for (const auto value : {L"", L";", L"fixed;", L";system", L"C:;;D:", L"all", L"remote", L"C", L"C:\\", L"1:"}) {
        write(file, replace(sample, L"[Discovery]\n", std::wstring(L"[Discovery]\nDrives=") + value + L"\n"));
        std::wstring errorFile;
        CheckAuto(RulePresets::Load(dir.path, &errorFile) == ERROR_BAD_FORMAT && errorFile == file &&
                  !retainedDiscovery.lifetime.expired(), "invalid drive selection replaced the catalog or lost its path");
    }
    for (const auto value : {L"C:\\Apps\\app.exe", L"C:app.exe", L"\\\\server\\app.exe", L"/Apps/app.exe",
                             L"..\\app.exe", L"Apps/../app.exe", L"Apps\\.. \\app.exe", L"Apps\\.\\app.exe",
                             L"Apps\\app.exe;", L";Apps\\app.exe", L"Apps\\\\app.exe", L"Apps\\app.exe\\",
                             L"Apps.\\app.exe", L"Apps\\app.exe:stream", L"Apps\\<app>.exe", L"Apps\\\"app.exe"}) {
        write(file, replace(sample, L"ProgramFiles=Example\\external-only.exe", std::wstring(L"DriveRoot=") + value));
        std::wstring errorFile;
        CheckAuto(RulePresets::Load(dir.path, &errorFile) == ERROR_BAD_FORMAT && errorFile == file &&
                  !retainedDiscovery.lifetime.expired(), "unsafe discovery path replaced the catalog or lost its filename");
    }

    // Реальный поиск выполняется только в изолированной временной папке, без службы и драйвера.
    TempDirectory applications;
    wchar_t systemDirectory[MAX_PATH]{};
    CheckAuto(GetSystemDirectoryW(systemDirectory, MAX_PATH), "cannot find signed discovery fixture");
    const std::wstring relative = applications.path.substr(3);
    const std::wstring uniqueName = applications.path.substr(applications.path.find_last_of(L"\\") + 1);
    const std::wstring signedName = uniqueName + L"-signed.exe", unsignedName = uniqueName + L"-unsigned.exe";
    const std::wstring signedApplication = applications.path + L"\\" + signedName;
    const std::wstring unsignedApplication = applications.path + L"\\" + unsignedName;
    CheckAuto(CopyFileW((std::wstring(systemDirectory) + L"\\cmd.exe").c_str(), signedApplication.c_str(), FALSE) &&
              CopyFileW(ModuleDirFile(L"auto_rules_tests.exe").c_str(), unsignedApplication.c_str(), FALSE),
              "cannot copy discovery executables");
    auto scanTemplate = replace(sample, L"Executables=external-only.exe", L"Executables=" + signedName + L";" + unsignedName);
    scanTemplate = replace(scanTemplate, L"ProgramFiles=Example\\external-only.exe",
        L"Drives=" + applications.path.substr(0, 2) + L"\nDriveRoot=" + relative + L"\\*.exe;" +
        relative + L"\\" + signedName);
    write(file, scanTemplate);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "cannot load isolated scan template");
    std::atomic_bool scanCancelled{false};
    size_t checkedFiles = 0;
    auto scan = RuleGenerator::Scan(scanCancelled, [&](size_t, size_t total) { checkedFiles = total; });
    CheckAuto(!scan.cancelled && checkedFiles == 2 && scan.rules.size() == 1 && scan.files.size() == 1 &&
              EqualNoCase(scan.rules[0].appPath, signedApplication),
              "configured discovery omitted a signed file, accepted an unsigned file or repeated verification");
    scan = {};
    // Junction не требует привилегии создания символических ссылок или режима разработчика.
    // Ни точный путь, ни маска не должны переходить через него в каталог с EXE.
    const std::wstring link = applications.File(L"linked");
    CheckAuto(CreateDirectoryW(link.c_str(), nullptr), "cannot create discovery junction directory");
    HANDLE junction = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    CheckAuto(junction != INVALID_HANDLE_VALUE, "cannot open discovery junction directory");
    struct {
        DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
        WORD length = 0, reserved = 0;
        WORD substituteOffset = 0, substituteLength = 0, printOffset = 0, printLength = 0;
        wchar_t names[2 * MAX_PATH + 16]{};
    } reparse;
    const std::wstring substitute = L"\\??\\" + applications.path;
    reparse.substituteLength = static_cast<WORD>(substitute.size() * sizeof(wchar_t));
    reparse.printOffset = static_cast<WORD>(reparse.substituteLength + sizeof(wchar_t));
    reparse.printLength = static_cast<WORD>(applications.path.size() * sizeof(wchar_t));
    reparse.length = static_cast<WORD>(8 + reparse.printOffset + reparse.printLength + sizeof(wchar_t));
    std::copy(substitute.begin(), substitute.end(), reparse.names);
    std::copy(applications.path.begin(), applications.path.end(), reparse.names + reparse.printOffset / sizeof(wchar_t));
    DWORD returned = 0;
    const bool linked = DeviceIoControl(junction, FSCTL_SET_REPARSE_POINT, &reparse, reparse.length + 8,
                                       nullptr, 0, &returned, nullptr) != FALSE;
    CloseHandle(junction);
    CheckAuto(linked, "cannot create discovery junction fixture");
    write(file, replace(scanTemplate, relative + L"\\*.exe;" + relative + L"\\" + signedName,
                        relative + L"\\linked\\" + signedName + L";" + relative + L"\\*\\" + signedName));
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "cannot load linked scan template");
    checkedFiles = 1;
    scan = RuleGenerator::Scan(scanCancelled, [&](size_t, size_t total) { checkedFiles = total; });
    CheckAuto(!scan.cancelled && checkedFiles == 0 && scan.rules.empty() && scan.files.empty(),
              "discovery followed a directory reparse point");
    CheckAuto(RemoveDirectoryW(link.c_str()), "cannot remove discovery directory link");
    scanCancelled.store(true);
    scan = RuleGenerator::Scan(scanCancelled, {});
    CheckAuto(scan.cancelled && scan.rules.empty() && scan.files.empty(), "cancelled discovery retained files or rules");
    CheckAuto(DeleteFileW(signedApplication.c_str()) && DeleteFileW(unsignedApplication.c_str()),
              "cannot remove discovery executables");
    write(file, sample);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "cannot restore catalog after discovery tests");

    for (const auto& invalid : {
            replace(sample, L"Protocol=17", L"Protocol=1"),
            replace(sample, L"198.51.100.0/24", L"198.51.100.0/99"),
            replace(sample, L"Example\\external-only.exe", L"..\\external-only.exe"),
            replace(sample, L"Name=caption", L"Name=missing"),
            replace(sample, L"Generate=1", L"Generate=1\nAutoWithoutSignature=2"),
            replace(sample, L"Executables=external-only.exe", L"Executables=C:\\Apps\\external-only.exe"),
            replace(sample, L"Executables=external-only.exe", L"Executables=external-only.exe;"),
            replace(sample, L"Executables=external-only.exe", L"Executables=*.exe"),
            replace(sample, L"Generate=1", L"Generate=1\nRequireServiceDll=1"),
            sample + L"[Rule.1]\nAction=allow\n"}) {
        write(file, invalid);
        CheckAuto(RulePresets::Load(dir.path) == ERROR_BAD_FORMAT, "malformed template was accepted");
    }
    // Непустые списки без значений не могут расширить разрешающее правило.
    for (const auto& [protocol, field, value, condition] : {
            std::tuple{L"6", L"RemotePorts", L"443", CondRemotePort},
            std::tuple{L"6", L"LocalPorts", L"443", CondLocalPort},
            std::tuple{L"1", L"IcmpTypes", L"8:0", CondIcmpType},
            std::tuple{L"58", L"IcmpTypes", L"128:0", CondIcmpType}}) {
        const std::wstring entry = std::wstring(field) + L"=" + value;
        auto valid = replace(sample, L"Protocol=17", std::wstring(L"Protocol=") + protocol);
        valid = replace(valid, L"Action=block", L"Action=allow");
        valid = replace(valid, L"RemotePorts=12345-12346", entry);
        write(file, valid);
        CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "valid constrained template was rejected");
        const auto constrained = PresetCatalogProbe::Inspect();
        const auto generated = RulePresets::Generate(L"C:\\Example\\external-only.exe", {});
        CheckAuto(generated.size() == 1 && generated[0].action == RuleAction::Allow &&
                  (generated[0].conds & condition), "valid template lost its restriction");
        for (const auto separators : {L",", L",,", L" , \t, "}) {
            write(file, replace(valid, entry, std::wstring(field) + L"=" + separators));
            std::wstring errorFile;
            CheckAuto(RulePresets::Load(dir.path, &errorFile) == ERROR_BAD_FORMAT && errorFile == file &&
                      !constrained.lifetime.expired(),
                      "separator-only template list was accepted, replaced the catalog or lost its filename");
            const auto retained = RulePresets::Generate(L"C:\\Example\\external-only.exe", {});
            CheckAuto(retained.size() == 1 && (retained[0].conds & condition),
                      "invalid list removed a live rule restriction");
        }
    }
    // Все свойства правила приложения доходят до создания и сохранения.
    const uint32_t appConditions = CondProto | CondDirection | CondRemoteAddr | CondLocalAddr |
        CondRemotePort | CondLocalPort | CondService | CondInterface | CondWfpFlags;
    auto complete = replace(sample, L"Name=caption", L"AutoName=1\nEnabled=0\nPriority=7\n"
        L"LocalPorts=1000-2000\nServices=Dnscache;WpnUserService_*;dnscache\nConditions=" +
        std::to_wstring(appConditions));
    write(file, complete);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "complete application rule was rejected");
    auto completeRules = RulePresets::Generate(L"C:\\Example\\external-only.exe", {});
    CheckAuto(completeRules.size() == 1, "complete application rule was not generated");
    const Rule& completeRule = completeRules.front();
    CheckAuto(completeRule.scope == RuleScope::App && !completeRule.enabled && completeRule.autoName &&
              completeRule.priority == 7 && completeRule.conds == appConditions &&
              completeRule.appPath == L"C:\\Example\\external-only.exe" &&
              completeRule.name == completeRule.BuildAutoName() && !completeRule.name.empty() &&
              completeRule.localPorts.size() == 1 && completeRule.localPorts[0].from == 1000 &&
              completeRule.localPorts[0].to == 2000 && completeRule.services.size() == 2 &&
              completeRule.services[0].name == L"Dnscache" && completeRule.services[1].name == L"WpnUserService_*" &&
              completeRule.remoteAddrs.size() == 1 && completeRule.localAddrs.size() == 1 &&
              completeRule.interfaceName == L"Example interface" && completeRule.conditionFlags == 17,
              "application rule properties were reset or omitted");
    CheckAuto(!PresetCatalogProbe::ContainsText(L"Local rule") &&
              !PresetCatalogProbe::ContainsText(L"%s :: %s"), "automatic names retained unused translations");
    AskRequest application;
    application.appPath = completeRule.appPath;
    application.appName = L"external-only.exe";
    for (bool interactive : {false, true}) {
        RuleStore store;
        CheckAuto((interactive ? RulePresets::ApplySelected(store, application, completeRules) :
                                 RulePresets::ApplyGenerated(store, completeRules)) == 1,
                  "complete application rule could not be saved");
        const auto saved = store.ForApp(application.appPath);
        CheckAuto(saved.size() == 1 && !saved[0].enabled && saved[0].autoName &&
                  saved[0].conds == appConditions && saved[0].services.size() == 2 &&
                  saved[0].localPorts.size() == 1 && saved[0].conditionFlags == 17,
                  "saving discarded application rule properties");
    }
    // Маска хранит выключенные значения, а не выкидывает их при загрузке.
    auto inactive = replace(complete, L"Conditions=" + std::to_wstring(appConditions), L"Conditions=0");
    write(file, inactive);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "disabled conditions were rejected");
    const auto inactiveRules = RulePresets::Generate(application.appPath, {});
    CheckAuto(inactiveRules.size() == 1 && inactiveRules[0].conds == 0 &&
              inactiveRules[0].remotePorts.size() == 1 && inactiveRules[0].localPorts.size() == 1 &&
              inactiveRules[0].remoteAddrs.size() == 1 && inactiveRules[0].localAddrs.size() == 1 &&
              inactiveRules[0].services.size() == 2 && inactiveRules[0].conditionFlags == 17 &&
              inactiveRules[0].interfaceName == L"Example interface", "inactive condition values were lost");
    auto ordered = replace(sample, L"Rules=1", L"Rules=3");
    ordered = replace(ordered, L"Name=caption", L"Name=caption\nPriority=20");
    ordered += L"[Rule.2]\nName=caption\nProtocol=6\nDirection=in\nAction=drop\nPriority=10\nEnabled=0\n"
               L"[Rule.3]\nName=caption\nProtocol=1\nDirection=any\nAction=allow\nPriority=10\nIcmpTypes=8:0\n";
    write(file, ordered);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "ordered application rules were rejected");
    const auto orderedRules = RulePresets::Generate(application.appPath, {});
    CheckAuto(orderedRules.size() == 3 && orderedRules[0].action == RuleAction::Drop &&
              !orderedRules[0].enabled && orderedRules[1].proto == Proto::Icmp &&
              orderedRules[1].icmpTypes.size() == 1 && orderedRules[2].proto == Proto::Udp,
              "rule priority or stable tie order was ignored");
    for (bool interactive : {false, true}) {
        RuleStore store;
        Rule manual;
        manual.appPath = application.appPath;
        manual.action = RuleAction::Block;
        manual.SetProto(ProtoFromNumber(99));
        store.Add(manual);
        const uint64_t before = store.version();
        CheckAuto((interactive ? RulePresets::Apply(store, application, orderedRules) :
                                 RulePresets::ApplyGenerated(store, orderedRules)) == 3 && store.version() == before + 1,
                  "ordered application rules were not saved as one batch");
        const auto saved = store.ForApp(application.appPath);
        CheckAuto(saved.size() == 4 && saved[0].id == manual.id && saved[1].action == RuleAction::Drop &&
                  !saved[1].enabled && saved[2].proto == Proto::Icmp && saved[3].proto == Proto::Udp,
                  "saving changed existing rule order, new priorities or enabled state");
        CheckAuto((interactive ? RulePresets::Apply(store, application, orderedRules) :
                                 RulePresets::ApplyGenerated(store, orderedRules)) == 0,
                  "disabled template was enabled or duplicated on repeated application");
        auto enable = orderedRules;
        enable.front().enabled = true;
        CheckAuto((interactive ? RulePresets::Apply(store, application, enable) :
                                 RulePresets::ApplyGenerated(store, enable)) == (interactive ? 1u : 0u) &&
                  store.ForApp(application.appPath)[1].enabled == interactive,
                  "interactive enabling or generated preservation of existing rules regressed");
    }
    // Для служб сохраняется штатная привязка, а явный список не смешивается с ней.
    auto serviceTemplate = replace(sample, L"Host=app", L"Host=app_service\nServices=ExampleService\n"
        L"ServiceNameFormat=fmt\nServiceTitleFormat=titlefmt");
    serviceTemplate += L"[Strings.0407]\ntitlefmt=%s (%s)\n";
    const std::vector<RulePresets::VerifiedService> hosted{{{L"ExampleService", L"Example service"}}};
    write(file, serviceTemplate);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "service binding fixture was rejected");
    const auto inheritedService = RulePresets::Generate(application.appPath, hosted);
    CheckAuto(inheritedService.size() == 1 && (inheritedService[0].conds & CondService) &&
              inheritedService[0].services.size() == 1 && inheritedService[0].services[0].name == L"ExampleService",
              "default service binding was changed");
    write(file, replace(serviceTemplate, L"Name=caption", L"Name=caption\nServices=SpecificService;UserService_*"));
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "explicit per-rule services were rejected");
    const auto explicitService = RulePresets::Generate(application.appPath, hosted);
    CheckAuto(explicitService.size() == 1 && explicitService[0].services.size() == 2 &&
              explicitService[0].services[0].name == L"SpecificService" &&
              explicitService[0].services[1].name == L"UserService_*", "per-rule services were overwritten by owner services");
    write(file, replace(sample, L"Name=caption", L"Name=caption\nServices="));
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS, "any-service condition was rejected");
    const auto anyService = RulePresets::Generate(application.appPath, {});
    CheckAuto(anyService.size() == 1 && (anyService[0].conds & CondService) && anyService[0].services.empty(),
              "explicit empty service condition became an unrestricted process rule");
    for (const auto& invalid : {
            replace(sample, L"Name=caption", L"Name=caption\nEnabled=2"),
            replace(sample, L"Name=caption", L"Name=caption\nAutoName=yes"),
            replace(sample, L"Name=caption", L"Name=caption\nPriority=-1"),
            replace(sample, L"Name=caption", L"Name=caption\nPriority=2147483648"),
            replace(sample, L"Name=caption", L"Name=caption\nConditions=2048"),
            replace(sample, L"Name=caption", L"Name=caption\nConditions=256"),
            replace(sample, L"Name=caption", L"Name=caption\nConditions=not-a-mask"),
            replace(sample, L"Name=caption", L"Name=caption\nConditions="),
            replace(sample, L"Name=caption", L"Name=caption\nServices=;"),
            replace(sample, L"Name=caption", L"Name=caption\nServices=Dnscache;"),
            replace(sample, L"Name=caption", L"Name=caption\nServices=Bad\\Service"),
            replace(sample, L"Name=caption", L"Name=caption\nScope=global"),
            replace(sample, L"Direction=out", L"Direction=any\nConditions=1"),
            replace(sample, L"Protocol=17", L"Protocol=any\nConditions=64"),
            replace(sample, L"Interface=Example interface", L"Interface=\nConditions=512")}) {
        write(file, invalid);
        const auto retained = PresetCatalogProbe::Inspect();
        std::wstring errorFile;
        CheckAuto(RulePresets::Load(dir.path, &errorFile) == ERROR_BAD_FORMAT && errorFile == file &&
                  !retained.lifetime.expired(), "invalid application properties replaced the catalog or lost their filename");
    }
    AppStorageTestAccess::TemplateLoadFailures(dir.path, file);
    // Системное автоправило управляется INI, а не номером IGMP в программе.
    const std::wstring system =
        L"[Template]\nId=system\nHost=postapp_pid_zero\nRules=1\nNameFormat=fmt\n"
        L"Generate=1\nAutoWithoutSignature=1\n"
        L"[Rule.1]\nName=caption\nProtocol=17\nDirection=out\nAction=block\nRemotePorts=40000\n"
        L"[Strings.0409]\nsystem=External system\ncaption=UDP\nfmt=%s - %s\n";
    write(file, system);
    CheckAuto(RulePresets::Load(dir.path) == ERROR_SUCCESS && RulePresets::GenerateSystem().size() == 1,
              "external system template could not be generated");
    AskRequest request;
    request.key.proto = Proto::Udp;
    request.key.rport = 40000;
    request.dir = Dir::Out;
    CheckAuto(RulePresets::CanAutoWithoutSignature(request), "system automatic flag was ignored");
    request.key.rport = 40001;
    CheckAuto(RulePresets::Suggest(request).empty(), "system template ignored port restrictions");
    CheckAuto(DeleteFileW(file.c_str()), "cannot remove system fixture");

    // Каждый поставляемый INI должен загружаться в одиночку без общего файла строк.
    WIN32_FIND_DATAW entry{};
    HANDLE find = FindFirstFileW(ModuleDirFile(L"templates\\*.ini").c_str(), &entry);
    CheckAuto(find != INVALID_HANDLE_VALUE, "cannot enumerate installed template fixtures");
    size_t count = 0;
    do {
        if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const auto source = ModuleDirFile(L"templates\\") + entry.cFileName;
        CheckAuto(CopyFileW(source.c_str(), file.c_str(), FALSE) &&
                  RulePresets::Load(dir.path) == ERROR_SUCCESS,
                  "shipped template depends on another INI file");
        CheckAuto(DeleteFileW(file.c_str()), "cannot remove independent template fixture");
        ++count;
    } while (FindNextFileW(find, &entry));
    FindClose(find);
    CheckAuto(count >= 164, "shipped templates were not copied next to the test executable");
    SetUiLang(previous);
    CheckAuto(RulePresets::Load() == ERROR_SUCCESS, "cannot restore shipped catalog");
    const auto shipped = PresetCatalogProbe::Inspect();
    CheckAuto(shipped.presets == count && shipped.ruleReferences > shipped.rules &&
              shipped.localizedStrings > shipped.uniqueLocalizedStrings,
              "shipped catalog did not share repeated data");
    std::cout << "External template loading tests passed: " << count << " independent INI files\n"
              << "Catalog memory: " << shipped.rules << " unique network definitions for "
              << shipped.ruleReferences << " rule references; " << shipped.uniqueLocalizedStrings
              << " unique selected-language texts for " << shipped.localizedStrings
              << " localized references; " << shipped.locations << " discovery paths\n";
}

} // анонимное пространство имён

#include "service_auto_rules_tests.h"

int main(int argc, char** argv) {
    CheckAuto(RulePresets::Load() == ERROR_SUCCESS, "cannot load external presets");
    if (argc == 2 && std::string(argv[1]) == "--template-editor-only") {
        TestTemplateEditor();
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--templates-only") {
        TestExternalPresetCatalog();
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--auto-regressions-only") {
        TestAutoRuleRegressions();
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--service-auto-only") {
        TestServiceAutomaticRules();
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--service-control-only") {
        TempDirectory dir;
        std::wstring error;
        CheckAuto(Settings::Open(dir.File(L"settings.db"), error), "cannot open test settings");
        AppStorageTestAccess::ServiceControlsWaitForQuestions();
        Settings::Close();
        std::cout << "Service control pending tests passed\n";
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--generation-scan") {
        std::atomic_bool cancel{false};
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        size_t scanned = 0, total = 0;
        const auto result = RuleGenerator::Scan(cancel, [&](size_t done, size_t count) {
            scanned = done;
            total = count;
        });
        CheckAuto(!result.cancelled && total > 0 && scanned == total && !result.rules.empty() &&
                  std::count_if(result.rules.begin(), result.rules.end(), [](const Rule& rule) {
                      return rule.scope == RuleScope::PostApp && rule.proto == ProtoFromNumber(2);
                  }) == 2 && std::none_of(result.rules.begin(), result.rules.end(), [](const Rule& rule) {
                      return RulePresets::ExcludedFromGeneration(rule.appPath);
                  }), "real system generation scan failed, omitted IGMP, or included excluded files");
        const auto visualRules = std::count_if(result.rules.begin(), result.rules.end(), [](const Rule& rule) {
            return EqualNoCase(rule.appName, L"devenv.exe");
        });
        const auto doSvcRules = std::count_if(result.rules.begin(), result.rules.end(), [](const Rule& rule) {
            return (rule.conds & CondService) && std::any_of(rule.services.begin(), rule.services.end(),
                [](const ServiceItem& service) { return EqualNoCase(service.name, L"DoSvc"); });
        });
        const auto userPushRules = std::count_if(result.rules.begin(), result.rules.end(), [](const Rule& rule) {
            return (rule.conds & CondService) && std::any_of(rule.services.begin(), rule.services.end(),
                [](const ServiceItem& service) { return service.name == L"WpnUserService_*"; });
        });
        std::cout << "Candidates checked: " << total << ", trusted files: " << result.files.size()
                  << ", generated rules: " << result.rules.size()
                  << ", Visual Studio rules: " << visualRules << ", DoSvc rules: " << doSvcRules
                  << ", WpnUserService_* rules: " << userPushRules << '\n';
        for (const auto& [name, label] : {
                std::pair{L"FeedbackHub.exe", "FeedbackHub.exe"},
                std::pair{L"MSPUB.EXE", "MSPUB.EXE"},
                std::pair{L"POWERPNT.EXE", "POWERPNT.EXE"},
                std::pair{L"WINWORD.EXE", "WINWORD.EXE"},
                std::pair{L"BackgroundDownload.exe", "BackgroundDownload.exe"},
                std::pair{L"Blend.exe", "Blend.exe"},
                std::pair{L"PerfWatson2.exe", "PerfWatson2.exe"},
                std::pair{L"iTunes.exe", "iTunes.exe"},
                std::pair{L"Wireshark.exe", "Wireshark.exe"},
                std::pair{L"SIHClient.exe", "SIHClient.exe"},
                std::pair{L"taskhostw.exe", "taskhostw.exe"},
                std::pair{L"XboxPcApp.exe", "XboxPcApp.exe"},
                std::pair{L"XboxPcAppFT.exe", "XboxPcAppFT.exe"},
                std::pair{L"Telegram.exe", "Telegram.exe"},
                std::pair{L"AppInstaller.exe", "AppInstaller.exe"},
                std::pair{L"WhatsApp.Root.exe", "WhatsApp.Root.exe"},
                std::pair{L"AMPLibraryAgent.exe", "AMPLibraryAgent.exe"},
                std::pair{L"AppleMusic.exe", "AppleMusic.exe"},
                std::pair{L"PhoneExperienceHost.exe", "PhoneExperienceHost.exe"},
                std::pair{L"NisSrv.exe", "NisSrv.exe"},
                std::pair{L"Time.exe", "Time.exe"},
                std::pair{L"PAD.Console.Host.exe", "PAD.Console.Host.exe"},
                std::pair{L"msedgewebview2.exe", "msedgewebview2.exe"}}) {
            const auto count = std::count_if(result.rules.begin(), result.rules.end(), [&](const Rule& rule) {
                return EqualNoCase(rule.appName, name);
            });
            std::cout << label << " rules: " << count << '\n';
        }
        return 0;
    }
    TempDirectory dir;
    wchar_t system[MAX_PATH]{}, self[MAX_PATH]{};
    CheckAuto(GetSystemDirectoryW(system, MAX_PATH) && GetModuleFileNameW(nullptr, self, MAX_PATH),
              "cannot find test executables");
    const std::wstring systemExe = std::wstring(system) + L"\\cmd.exe";
    const std::wstring signedPath = dir.File(L"chrome.exe");
    const std::wstring otherSignedPath = dir.File(L"msedge.exe");
    const std::wstring unsignedPath = dir.File(L"curl.exe");
    const std::wstring unsignedGeneratedPath = dir.File(L"winget.exe");
    const std::wstring unknownPath = dir.File(L"unknown.exe");
    CheckAuto(CopyFileW(systemExe.c_str(), signedPath.c_str(), FALSE) &&
              CopyFileW(systemExe.c_str(), otherSignedPath.c_str(), FALSE) &&
              CopyFileW(systemExe.c_str(), unknownPath.c_str(), FALSE) &&
              CopyFileW(self, unsignedPath.c_str(), FALSE) &&
              CopyFileW(self, unsignedGeneratedPath.c_str(), FALSE), "cannot copy test executables");
    for (const wchar_t* name : {L"CopilotApp.exe", L"explorer.exe", L"MpCmdRun.exe",
                                L"Discord.exe", L"obs64.exe", L"OneDrive.exe",
                                L"OneDrive.Sync.Service.exe", L"OneDriveUpdaterService.exe", L"msiexec.exe",
                                L"YandexDisk4.exe", L"AnyDesk.exe", L"RustDesk.exe", L"TeamViewer.exe",
                                L"TeamViewer_Service.exe", L"AppHostRegistrationVerifier.exe",
                                L"backgroundTaskHost.exe", L"HxOutlook.exe", L"WWAHost.exe",
                                L"Photos.exe", L"wslservice.exe", L"git-remote-https.exe", L"steamservice.exe",
                                L"SearchHost.exe", L"SoftLandingTask.exe", L"Y.Music.exe", L"MoUsoCoreWorker.exe"})
        CheckAuto(CopyFileW(systemExe.c_str(), dir.File(name).c_str(), FALSE),
                  "cannot copy captured-preset test executable");
    GeneratedIgmp(dir.File(L"generation.db"));
    GeneratedRules(signedPath, unsignedGeneratedPath, dir.File(L"TeamViewer_Service.exe"));
    GeneratedServiceDllIsolation(signedPath, unsignedGeneratedPath);
    GeneratedExecutableSelection(systemExe);
    GeneratedOfficeAndFeedback(systemExe, self);
    GeneratedNewPrograms(systemExe, self);
    ServiceDllRegistry();
    GeneratedDefenderNis(systemExe, self);
    GeneratedDoSvc(systemExe, unsignedGeneratedPath);
    GenerationDiscovery();
    GenerationDialog();
    std::wstring error;
    CheckAuto(Settings::Open(dir.File(L"settings.db"), error), "cannot open test settings");
    CheckAuto(!Settings::GetBool(Settings::Key::kAutoCreatePresetRules, false),
              "automatic rules are enabled by default");
    CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true), "setting write failed");
    Settings::Close();
    CheckAuto(Settings::Open(dir.File(L"settings.db"), error) &&
              Settings::GetBool(Settings::Key::kAutoCreatePresetRules, false),
              "automatic rule setting did not survive reopening");
    AppStorageTestAccess::IgmpAutomatic();
    AppStorageTestAccess::IgmpInboundAutomatic();
    AppStorageTestAccess::IgmpUnknownDirection();
    AppStorageTestAccess::IgmpInboundSetting();
    AppStorageTestAccess::IgmpInboundDisabledWhileQueued();
    AppStorageTestAccess::IgmpInboundManualIsolation();
    AppStorageTestAccess::IgmpAmbiguousOwner();
    AppStorageTestAccess::IgmpDriverCallbacks();
    AppStorageTestAccess::IgmpSetting();
    AppStorageTestAccess::IgmpDisabledWhileQueued();
    AppStorageTestAccess::IgmpOldSession();
    AppStorageTestAccess::IgmpManualIsolation();
    AppStorageTestAccess::IgmpUnrelatedManualRequest();
    AppStorageTestAccess::IgmpDuringSignatureCheck(signedPath);
    AppStorageTestAccess::UserPushService();
    AppStorageTestAccess::Disabled(signedPath);
    AppStorageTestAccess::EnableForExisting(signedPath);
    AppStorageTestAccess::Signed(signedPath);
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"CopilotApp.exe"), 48, 6, 5353, 5353,
                                              Proto::Udp, L"192.0.2.1", L"224.0.0.251");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"git-remote-https.exe"), 76, 1, 28907, 28906,
                                              Proto::Tcp, L"127.0.0.1", L"127.0.0.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"steamservice.exe"), 77, 1, 9191, 443,
                                              Proto::Tcp, L"192.168.0.196", L"23.11.40.157");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"steamservice.exe"), 78, 1, 9191, 80,
                                              Proto::Tcp, L"192.168.0.196", L"23.11.40.157");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"SearchHost.exe"), 79, 1, 49733, 80,
                                              Proto::Tcp, L"192.168.0.225", L"23.11.40.157");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"SearchHost.exe"), 80, 1, 49733, 443,
                                              Proto::Tcp, L"192.168.0.225", L"23.11.40.157");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"SoftLandingTask.exe"), 81, 1, 54085, 80,
                                              Proto::Tcp, L"192.168.219.24", L"20.76.64.74");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"SoftLandingTask.exe"), 82, 1, 54085, 443,
                                              Proto::Tcp, L"192.168.219.24", L"20.76.64.74");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"Y.Music.exe"), 83, 1, 57179, 80,
                                              Proto::Tcp, L"192.168.219.24", L"141.8.134.77");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"Y.Music.exe"), 84, 1, 57179, 443,
                                              Proto::Tcp, L"192.168.219.24", L"141.8.134.77");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"MoUsoCoreWorker.exe"), 85, 1, 41085, 443,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"explorer.exe"), 49, 1, 40049, 80,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"MpCmdRun.exe"), 50, 1, 40050, 443,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"Discord.exe"), 51, 1, 40051, 80,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"obs64.exe"), 52, 2, 61822, 61821,
                                              Proto::Tcp, L"127.0.0.1", L"127.0.0.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"OneDrive.exe"), 53, 1, 64153, 80,
                                              Proto::Tcp, L"192.0.2.1", L"23.12.158.97");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"OneDrive.Sync.Service.exe"), 54, 1, 64156, 443,
                                              Proto::Tcp, L"192.0.2.1", L"23.103.242.129");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"YandexDisk4.exe"), 55, 2, 53002, 53001,
                                              Proto::Tcp, L"127.0.0.1", L"127.0.0.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"AppHostRegistrationVerifier.exe"), 56, 1, 64233, 80,
                                              Proto::Tcp, L"192.0.2.1", L"104.18.21.226");
    AppStorageTestAccess::UnattributedService(dir.File(L"msiexec.exe"), 57, 80);
    AppStorageTestAccess::UnattributedService(dir.File(L"OneDriveUpdaterService.exe"), 58, 80);
    AppStorageTestAccess::UnattributedService(dir.File(L"OneDriveUpdaterService.exe"), 59, 443);
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"AnyDesk.exe"), 60, 2, 41060, 53,
                                              Proto::Udp, L"192.0.2.1", L"1.1.1.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"TeamViewer.exe"), 61, 2, 5939, 52480,
                                              Proto::Tcp, L"127.0.0.1", L"127.0.0.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"RustDesk.exe"), 67, 2, 41067, 21116,
                                              Proto::Udp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"RustDesk.exe"), 68, 2, 41068, 21115,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"backgroundTaskHost.exe"), 69, 1, 41069, 80,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"HxOutlook.exe"), 70, 1, 41070, 80,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"WWAHost.exe"), 73, 1, 41073, 80,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"WWAHost.exe"), 74, 1, 41074, 443,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::SignedCapturedPreset(dir.File(L"Photos.exe"), 71, 1, 41071, 443,
                                              Proto::Tcp, L"192.0.2.1", L"198.51.100.1");
    AppStorageTestAccess::UnattributedService(dir.File(L"wslservice.exe"), 72, 80);
    AppStorageTestAccess::UnattributedService(dir.File(L"TeamViewer_Service.exe"), 62, 80);
    AppStorageTestAccess::UnattributedService(dir.File(L"TeamViewer_Service.exe"), 63, 443);
    AppStorageTestAccess::UnattributedService(dir.File(L"TeamViewer_Service.exe"), 64, 5938);
    AppStorageTestAccess::UnattributedService(dir.File(L"TeamViewer_Service.exe"), 65, 5353,
                                             Proto::Udp, 5353, L"224.0.0.251", L"192.0.2.1");
    AppStorageTestAccess::UnattributedService(dir.File(L"TeamViewer_Service.exe"), 66, 5353,
                                             Proto::Udp, 5353, L"::1", L"ff02::fb");
    AppStorageTestAccess::UnattributedService(dir.File(L"TeamViewer_Service.exe"), 75, 5353,
                                             Proto::Udp, 5353, L"192.168.219.24", L"224.0.0.251");
    const std::wstring package = TestWindowsStorePath();
    if (!package.empty()) AppStorageTestAccess::SignedPackage(package);
    else std::cout << "package automatic rules test skipped: Microsoft Store not found\n";
    AppStorageTestAccess::OptionalSignature(unsignedPath);
    AppStorageTestAccess::ManualFallback(unsignedPath, true);
    AppStorageTestAccess::ManualFallback(unknownPath, false);
    AppStorageTestAccess::DisabledDuringCheck(signedPath);
    AppStorageTestAccess::TimedOutRequests(signedPath);
    AppStorageTestAccess::ManualRequestIsolation(signedPath, otherSignedPath);
    AppStorageTestAccess::SignatureFailureManualIsolation(signedPath, otherSignedPath);
    AppStorageTestAccess::FinishedBeforeDeadline(signedPath);
    AppStorageTestAccess::FinishedAfterDeadline(signedPath);
    AppStorageTestAccess::TimeoutTimer(signedPath);
    AppStorageTestAccess::OldSession(signedPath);
    AppStorageTestAccess::ShutdownDuringCheck(signedPath);
    Settings::Close();
    std::cout << "automatic rule tests passed\n";
    return 0;
}
