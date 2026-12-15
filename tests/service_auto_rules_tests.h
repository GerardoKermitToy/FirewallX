#pragma once

// Проверки автономной службы используют настоящие Ingest, RuleStore и SQLite,
// но не устанавливают службу, не открывают драйвер и не меняют рабочую БД.
namespace {

struct ServiceAutoRulesFixture {
    TempDirectory directory;
    RuleStore rules;
    AutoRuleQueue queue;
    std::wstring path = directory.File(L"generation.db");

    explicit ServiceAutoRulesFixture(bool enabled = true,
                                    FirewallPolicy policy = FirewallPolicy::Learning) {
        verdicts.clear();
        std::wstring error;
        CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, enabled) &&
                  FirewallPolicySetting::Save(policy) && rules.LoadOnce(path, error),
                  "cannot prepare service automatic rules fixture");
        Ingest::Instance().Attach(&rules, nullptr, IngestMode::Service, policy);
        Ingest::Instance().BeginDriverSession(testSession.Begin());
    }
    ~ServiceAutoRulesFixture() {
        Ingest::Instance().EndDriverSession(testSession.End());
        Ingest::Instance().Detach();
    }
    void Process(bool local = true) { Ingest::Instance().ProcessServiceAutoRules(queue, local); }
    void Complete() {
        while (queue.size()) {
            if (queue.Worker())
                CheckAuto(WaitForSingleObject(queue.Worker(), 30000) == WAIT_OBJECT_0,
                          "service signature worker did not finish");
            Process();
        }
    }
    size_t SavedCount() const {
        RuleStore saved;
        std::wstring error;
        CheckAuto(saved.LoadOnce(path, error), "cannot read service automatic rules database");
        return saved.Count();
    }
    void Igmp(uint64_t id) {
        pmkext::ConnectionFixedV4 event{};
        event.external_connection_id = id;
        event.protocol = 2;
        event.direction = 0;
        event.payload_layer = 3;
        IpAddr local, remote;
        CheckAuto(ParseIpAddr(L"192.0.2.1", local) && ParseIpAddr(L"224.0.0.22", remote),
                  "invalid service IGMP addresses");
        std::memcpy(event.local_ip, local.b, sizeof(event.local_ip));
        std::memcpy(event.remote_ip, remote.b, sizeof(event.remote_ip));
        on_connection_v4(&event, nullptr, 0);
    }
};

void CheckServiceBlocked(size_t expected) {
    CheckAuto(!Ingest::Instance().waiting() && verdicts.size() == expected &&
              std::all_of(verdicts.begin(), verdicts.end(), [](const auto& verdict) {
                  return verdict.second == pmkext::Verdict::Block ||
                         verdict.second == pmkext::Verdict::Drop;
              }), "service automatic failure did not block every request exactly once");
}

void TestServiceAutoGates() {
    for (const auto policy : {FirewallPolicy::BlockAll, FirewallPolicy::Block,
                              FirewallPolicy::Learning, FirewallPolicy::Allow,
                              FirewallPolicy::AllowAll}) {
        for (bool enabled : {false, true}) {
            if (enabled && policy == FirewallPolicy::Learning) continue;
            ServiceAutoRulesFixture fixture(enabled, policy);
            fixture.Igmp(1001);
            fixture.Process();
            CheckAuto(!Ingest::Instance().ServiceAutoRulesEnabled() &&
                      !Ingest::Instance().waiting() && verdicts.size() == 1 &&
                      fixture.rules.Count() == 0 && fixture.SavedCount() == 0 &&
                      !fixture.queue.Worker(), "service ignored the automatic setting or selected policy");
        }
    }
    ServiceAutoRulesFixture fixture;
    // При передаче локального маршрута GUI ещё может удерживать запись в БД.
    fixture.Igmp(1002);
    fixture.Process(false);
    CheckServiceBlocked(1);
    Ingest::Instance().SetServiceProxying(true);
    fixture.Igmp(1003);
    fixture.Process(false);
    CheckServiceBlocked(2);
    CheckAuto(fixture.rules.Count() == 0, "proxy service created an automatic rule");
}

void TestServiceAutomaticIgmp() {
    ServiceAutoRulesFixture fixture;
    fixture.Igmp(1010);
    fixture.Igmp(1011);
    CheckAuto(Ingest::Instance().waiting() == 2 && verdicts.empty(),
              "service did not retain the whole group for automatic rules");
    fixture.Process();
    CheckAuto(!Ingest::Instance().waiting() && verdicts.size() == 2 &&
              fixture.rules.PostApps().size() == 1 && fixture.SavedCount() == 1 &&
              fixture.rules.readOnly() && !fixture.queue.Worker() &&
              std::all_of(verdicts.begin(), verdicts.end(), [](const auto& verdict) {
                  return verdict.second == pmkext::Verdict::PermanentAccept;
              }), "service IGMP rule was not saved before resolving both callbacks");
    fixture.Igmp(1012);
    CheckAuto(verdicts.size() == 3 && !Ingest::Instance().waiting() &&
              fixture.rules.Count() == 1 && fixture.SavedCount() == 1,
              "service failed to reuse its saved automatic rule");
}

void TestServiceAutomaticSignature(const std::wstring& signedPath,
                                   const std::wstring& unsignedPath,
                                   const std::wstring& unknownPath) {
    {
        ServiceAutoRulesFixture fixture;
        const auto first = IngestTestAccess::Park(Ingest::Instance(), signedPath, 1020, 41020);
        const auto second = IngestTestAccess::Park(Ingest::Instance(), signedPath, 1021, 41021);
        fixture.Process();
        CheckAuto(fixture.queue.Worker() && verdicts.empty(),
                  "service signature verification did not run in the background");
        fixture.Complete();
        CheckAuto(!Ingest::Instance().IsPending(first) && !Ingest::Instance().IsPending(second) &&
                  verdicts.size() == 2 && fixture.rules.Count() == 4 && fixture.SavedCount() == 4 &&
                  fixture.rules.readOnly(), "service did not save the signed application's preset");
    }
    for (const auto& path : {unsignedPath, unknownPath}) {
        ServiceAutoRulesFixture fixture;
        IngestTestAccess::Park(Ingest::Instance(), path, 1022, 41022);
        IngestTestAccess::Park(Ingest::Instance(), path, 1023, 41023);
        fixture.Process();
        fixture.Complete();
        CheckServiceBlocked(2);
        CheckAuto(fixture.rules.Count() == 0 && fixture.SavedCount() == 0,
                  "service created a rule for an untrusted file or missing preset");
    }
}

void TestServiceOptionalSignature(const std::wstring& unsignedPath) {
    TempDirectory directory;
    Rule rule;
    rule.appPath = unsignedPath;
    rule.appName = L"Optional signature service test";
    rule.conds = CondProto | CondDirection | CondRemotePort;
    rule.proto = Proto::Tcp;
    rule.dir = Dir::Out;
    rule.remotePorts = {{443, 443}};
    RulePresets::TemplateDocument document;
    CheckAuto(RulePresets::TemplateFromRules(unsignedPath, rule.appName, std::span(&rule, 1), document)
                  == ERROR_SUCCESS, "cannot prepare service optional signature template");
    document.settings[L"autowithoutsignature"] = L"1";
    CheckAuto(RulePresets::SaveTemplate(directory.File(L"optional.ini"), document) == ERROR_SUCCESS,
              "cannot save service optional signature template");
    {
        ServiceAutoRulesFixture fixture;
        IngestTestAccess::Park(Ingest::Instance(), unsignedPath, 1030, 41030);
        fixture.Process();
        CheckAuto(!fixture.queue.Worker() && !Ingest::Instance().waiting() &&
                  verdicts.size() == 1 && fixture.rules.Count() == 1 && fixture.SavedCount() == 1,
                  "service ignored the explicit unsigned-template exception");
    }
    CheckAuto(DeleteFileW(directory.File(L"optional.ini").c_str()) &&
              RulePresets::Load() == ERROR_SUCCESS, "cannot restore templates after service test");
}

void TestServiceAutomaticSaveFailure() {
    ServiceAutoRulesFixture fixture;
    sqlite3* database = nullptr;
    CheckAuto(sqlite3_open16(fixture.path.c_str(), &database) == SQLITE_OK &&
              sqlite3_exec(database,
                  "CREATE TRIGGER fail_auto BEFORE INSERT ON rules BEGIN "
                  "SELECT RAISE(ABORT, 'automatic save failure'); END;",
                  nullptr, nullptr, nullptr) == SQLITE_OK,
              "cannot prepare automatic save failure");
    sqlite3_close(database);
    fixture.Igmp(1040);
    fixture.Process();
    CheckServiceBlocked(1);
    CheckAuto(fixture.rules.Count() == 0 && fixture.SavedCount() == 0 &&
              !fixture.rules.dbError().empty() && fixture.rules.readOnly(),
              "failed service save published an in-memory Allow or retained the database writer");
}

void StartBlockedServiceCheck(ServiceAutoRulesFixture& fixture,
                              const std::wstring& signedPath, HANDLE gate) {
    fixture.queue.autoSignature_ = std::make_shared<AutoSignatureCheck>();
    fixture.queue.autoSignature_->path = signedPath;
    fixture.queue.autoSignature_->rulePath = signedPath;
    auto* context = new AppStorageTestAccess::BlockedCheck{gate, fixture.queue.autoSignature_};
    fixture.queue.autoSignatureThread_ = CreateThread(nullptr, 0,
        &AppStorageTestAccess::RunBlocked, context, 0, nullptr);
    CheckAuto(fixture.queue.Worker() != nullptr, "cannot start blocked service signature check");
}

void TestServiceAutomaticCancellation(const std::wstring& signedPath) {
    for (unsigned reason = 0; reason < 4; ++reason) {
        ServiceAutoRulesFixture fixture;
        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CheckAuto(gate != nullptr, "cannot create service signature gate");
        StartBlockedServiceCheck(fixture, signedPath, gate);
        IngestTestAccess::Park(Ingest::Instance(), signedPath, 1050, 41050);
        fixture.Process();
        CheckAuto(fixture.queue.size() == 1 && verdicts.empty(), "service check was not queued");
        if (reason == 0) {
            fixture.queue.autoRequests_.front().deadline = GetTickCount64() - 1;
        } else if (reason == 1) {
            CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, false),
                      "cannot disable automatic rules during service check");
        } else if (reason == 2) {
            Ingest::Instance().SetServiceProxying(true);
        } else {
            Ingest::Instance().EndDriverSession(testSession.End());
            Ingest::Instance().BeginDriverSession(testSession.Begin());
        }
        if (reason != 1) fixture.Process(reason != 2);
        if (reason == 0 || reason == 2) CheckServiceBlocked(1);
        SetEvent(gate);
        CheckAuto(WaitForSingleObject(fixture.queue.Worker(), 30000) == WAIT_OBJECT_0,
                  "blocked service worker did not finish");
        fixture.Process(reason != 2);
        CloseHandle(gate);
        CheckAuto(!fixture.queue.Worker() && !Ingest::Instance().waiting() &&
                  fixture.rules.Count() == 0 && fixture.SavedCount() == 0,
                  "cancelled, disabled or stale service check created a rule");
        if (reason != 3) CheckServiceBlocked(1);
        else CheckAuto(verdicts.empty(), "stale service request answered the new driver session");
    }
}

void TestServiceAutomaticReload() {
    ServiceAutoRulesFixture fixture(false);
    CheckAuto(Settings::SetBool(Settings::Key::kAutoCreatePresetRules, true) &&
              Ingest::Instance().ReloadServiceRules(fixture.path) &&
              Ingest::Instance().ServiceAutoRulesEnabled(),
              "local service handoff did not reload automatic rule setting");
    fixture.Igmp(1060);
    fixture.Process();
    CheckAuto(fixture.rules.Count() == 1 && fixture.SavedCount() == 1,
              "service did not enable automatic rules after handoff");
}

void TestServiceAutomaticWriterHandoff() {
    ServiceAutoRulesFixture fixture;
    const HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const HANDLE finish = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CheckAuto(ready && finish, "cannot create database writer test events");
    std::thread desktop([&] {
        RuleStore editor;
        std::wstring error;
        CheckAuto(editor.AttachDatabase(fixture.path, error), "cannot acquire GUI database writer");
        SetEvent(ready);
        CheckAuto(WaitForSingleObject(finish, 30000) == WAIT_OBJECT_0, "GUI writer test did not finish");
        Rule rule;
        rule.scope = RuleScope::App;
        rule.appPath = L"C:\\Apps\\manual-rule.exe";
        rule.action = RuleAction::Block;
        editor.Add(rule);
        CheckAuto(editor.dbError().empty(), "cannot save manual GUI rule during handoff");
    });
    CheckAuto(WaitForSingleObject(ready, 30000) == WAIT_OBJECT_0, "GUI writer did not become ready");
    fixture.Igmp(1070);
    fixture.Process();
    CheckServiceBlocked(1);
    CheckAuto(fixture.rules.Count() == 0 && fixture.SavedCount() == 0,
              "service overwrote the connected GUI writer");
    SetEvent(finish);
    desktop.join();
    CloseHandle(ready);
    CloseHandle(finish);
    fixture.Igmp(1071);
    fixture.Process();
    CheckAuto(!Ingest::Instance().waiting() && fixture.rules.Count() == 2 &&
              fixture.SavedCount() == 2 &&
              fixture.rules.ForApp(L"C:\\Apps\\manual-rule.exe").size() == 1,
              "service failed to preserve the latest GUI snapshot when resuming writes");

    // GUI ждёт краткую запись службы до чтения БД, а не загружает старый снимок.
    RuleStore writer;
    std::wstring error;
    CheckAuto(writer.AttachDatabase(fixture.path, error), "cannot begin service writer handoff");
    const HANDLE entering = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CheckAuto(entering != nullptr, "cannot create GUI writer handoff event");
    std::thread reader([&] {
        SetEvent(entering);
        RuleStore editor;
        std::wstring localError;
        CheckAuto(editor.AttachDatabase(fixture.path, localError) && editor.Count() == 3,
                  "GUI loaded a stale snapshot during service write");
    });
    CheckAuto(WaitForSingleObject(entering, 30000) == WAIT_OBJECT_0,
              "GUI did not enter database handoff");
    Rule added;
    added.appPath = L"C:\\Apps\\saved-by-service.exe";
    writer.Add(added);
    writer.DetachDatabase();
    reader.join();
    CloseHandle(entering);
}

struct ServiceAutomaticWaitProbe {
    static inline unsigned calls = 0;
    static DWORD Wait(DWORD count, const HANDLE* handles, DWORD timeout, bool&, bool&) {
        if (calls++ == 0) {
            CheckAuto(count == 4 && handles[3] && timeout <= 5000,
                      "service did not wait for its signature worker and deadline");
            CheckAuto(WaitForSingleObject(handles[3], 30000) == WAIT_OBJECT_0,
                      "event-driven service worker did not finish");
            return WAIT_OBJECT_0 + 3;
        }
        CheckAuto(count == 3 && !Ingest::Instance().waiting() && verdicts.size() == 1,
                  "service polled instead of handling signature completion");
        return WAIT_OBJECT_0;
    }
};

void TestServiceAutomaticWait(const std::wstring& signedPath) {
    ServiceAutoRulesFixture fixture;
    IngestTestAccess::Park(Ingest::Instance(), signedPath, 1080, 41080);
    ServiceAutomaticWaitProbe::calls = 0;
    IngestWorkProbe::serviceLoopWait = &ServiceAutomaticWaitProbe::Wait;
    IngestWorkProbe::ServiceMaintenance(true);
    IngestWorkProbe::serviceLoopWait = nullptr;
    CheckAuto(ServiceAutomaticWaitProbe::calls == 2 && fixture.SavedCount() == 4,
              "service event loop did not save the automatic rule");
}

void TestServiceAutomaticRules() {
    TempDirectory files;
    const std::wstring signedPath = files.File(L"chrome.exe");
    const std::wstring unsignedPath = files.File(L"curl.exe");
    const std::wstring unknownPath = files.File(L"unknown.exe");
    CheckAuto(CopyFileW(SystemDirFile(L"cmd.exe").c_str(), signedPath.c_str(), FALSE) &&
              CopyFileW(ModulePath().c_str(), unsignedPath.c_str(), FALSE) &&
              CopyFileW(SystemDirFile(L"cmd.exe").c_str(), unknownPath.c_str(), FALSE),
              "cannot prepare service test executables");
    std::wstring error;
    CheckAuto(Settings::Open(files.File(L"settings.db"), error), "cannot open service test settings");
    TestServiceAutoGates();
    TestServiceAutomaticIgmp();
    TestServiceAutomaticSignature(signedPath, unsignedPath, unknownPath);
    TestServiceOptionalSignature(unsignedPath);
    TestServiceAutomaticSaveFailure();
    TestServiceAutomaticCancellation(signedPath);
    TestServiceAutomaticReload();
    TestServiceAutomaticWriterHandoff();
    TestServiceAutomaticWait(signedPath);
    Settings::Close();
    std::cout << "Service automatic rule tests passed\n";
}

} // анонимное пространство имён
