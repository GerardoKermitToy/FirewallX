#pragma once
#include "duplex_pipe/pipe_transport.h"
#include <thread>

namespace {

struct ServiceSnapshotTestScope {
    DriverVerdictSession session;
    bool displayEnabled = FlowStore::Instance().enabled();
    bool monitoringEnabled = serviceMonitoring;
    ServiceSnapshotTestScope() {
        captureSession = &session;
        serviceMonitoring = true;
        FlowStore::Instance().Enable(false);
        deferServiceRefresh = true;
        serviceSnapshotCurrent = true;
        sentVerdicts.clear();
        serviceRefreshRequested = serviceRefreshCompleted = 0;
    }
    ~ServiceSnapshotTestScope() {
        IngestWorkProbe::afterPolicyMatch = nullptr;
        serviceSnapshotCurrent = true;
        deferServiceRefresh = false;
        serviceMonitoring = monitoringEnabled;
        captureSession = nullptr;
        hostedByPid.clear();
        FlowStore::Instance().Reset();
        FlowStore::Instance().Enable(displayEnabled);
    }
    void Publish(DWORD pid, std::initializer_list<const wchar_t*> names) {
        SetServices(pid, names);
        serviceSnapshotCurrent = true;
        serviceRefreshCompleted = serviceRefreshRequested;
    }
};

void AddSharedServiceRules(RuleStore& rules, const AskRequest& request,
                          RuleScope scope, RuleAction action, bool fallback = true) {
    Rule restricted;
    restricted.scope = scope;
    if (scope == RuleScope::App) restricted.appPath = request.appPath;
    restricted.conds = CondService;
    restricted.services = {{L"ServiceA", L""}};
    restricted.action = action;
    rules.Add(restricted);
    if (fallback) {
        Rule other = restricted;
        other.id = 0;
        other.conds = CondNone;
        other.action = action == RuleAction::Allow ? RuleAction::Block : RuleAction::Allow;
        rules.Add(other);
    }
}

void TestServiceSnapshotVerdicts() {
    for (auto mode : {IngestMode::Desktop, IngestMode::Service})
    for (auto policy : {FirewallPolicy::Learning, FirewallPolicy::Block, FirewallPolicy::Allow})
    for (auto scope : {RuleScope::Global, RuleScope::App})
    for (auto action : {RuleAction::Allow, RuleAction::Block}) {
        ServiceSnapshotTestScope fixture;
        const AskRequest request = Request(L"C:\\Apps\\shared-service.exe", Proto::Udp, 50001);
        fixture.Publish(request.pid, {L"ServiceA"});
        RuleStore rules;
        AddSharedServiceRules(rules, request, scope, action);
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr, mode, policy);
        ingest->BeginDriverSession(fixture.session.Begin());
        // Callback уже пришёл, но в опубликованной карте всё ещё только A.
        serviceSnapshotCurrent = false;
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 1, {});
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 2, {});
        Check(sentVerdicts.empty() && ingest->waiting() == 2,
              "stale shared-process composition issued an immediate verdict");
        ingest->FlushVerdicts();
        std::vector<AskRequest> pending;
        ingest->TakePending(pending);
        Check(sentVerdicts.empty() && pending.empty() && ingest->waiting() == 2 &&
                  serviceRefreshRequested == 1,
              "dirty snapshot issued a fallback verdict, Ask, or repeated SCM request");
        fixture.Publish(request.pid, {L"ServiceA", L"ServiceB"});
        ingest->FlushVerdicts();
        const auto expected = ExpectedPersistentVerdict(
            action == RuleAction::Allow ? RuleAction::Block : RuleAction::Allow);
        Check(sentVerdicts.size() == 2 && sentVerdicts[0] == std::pair{uint64_t{1}, expected} &&
                  sentVerdicts[1] == std::pair{uint64_t{2}, expected} && ingest->waiting() == 0,
              "fresh shared-process composition did not settle each obligation correctly");
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 3, {});
        Check(sentVerdicts.size() == 3 && sentVerdicts.back().second == expected &&
                  serviceRefreshRequested == 1,
              "fresh service snapshot unnecessarily requested another SCM enumeration");
        ingest->EndDriverSession(fixture.session.End());
    }
}

struct ServiceSnapshotRaceProbe {
    static inline DWORD pid = 0;
    static inline bool publish = false;
    static void Change() {
        IngestWorkProbe::afterPolicyMatch = nullptr;
        if (publish) SetServices(pid, {L"ServiceA", L"ServiceB"});
        else serviceSnapshotCurrent = false;
    }
};

void TestServiceSnapshotVerdictRace() {
    for (auto mode : {IngestMode::Desktop, IngestMode::Service})
    for (auto action : {RuleAction::Allow, RuleAction::Block})
    for (bool publish : {false, true}) {
        ServiceSnapshotTestScope fixture;
        const AskRequest request = Request(L"C:\\Apps\\service-verdict-race.exe", Proto::Udp, 50001);
        fixture.Publish(request.pid, {L"ServiceA"});
        RuleStore rules;
        AddSharedServiceRules(rules, request, RuleScope::Global, action);
        const auto rulesVersion = rules.version();
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr, mode);
        ingest->BeginDriverSession(fixture.session.Begin());
        ServiceSnapshotRaceProbe::pid = request.pid;
        ServiceSnapshotRaceProbe::publish = publish;
        IngestWorkProbe::afterPolicyMatch = ServiceSnapshotRaceProbe::Change;
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 10, {});
        if (!publish) {
            Check(sentVerdicts.empty() && ingest->waiting() == 1,
                  "SCM invalidation after a matching rule did not defer the verdict");
            fixture.Publish(request.pid, {L"ServiceA", L"ServiceB"});
            ingest->FlushVerdicts();
        }
        const auto expected = ExpectedPersistentVerdict(
            action == RuleAction::Allow ? RuleAction::Block : RuleAction::Allow);
        Check(sentVerdicts.size() == 1 && sentVerdicts.front() == std::pair{uint64_t{10}, expected} &&
                  !ingest->waiting() && rules.version() == rulesVersion,
              "snapshot change between matching and committing applied the old service rule");
        ingest->EndDriverSession(fixture.session.End());
    }
}

void TestServiceSnapshotPendingRace() {
    for (auto mode : {IngestMode::Desktop, IngestMode::Service}) {
        ServiceSnapshotTestScope fixture;
        const AskRequest request = Request(L"C:\\Apps\\service-flush-race.exe", Proto::Udp, 50001);
        fixture.Publish(request.pid, {L"ServiceA"});
        RuleStore rules;
        AddSharedServiceRules(rules, request, RuleScope::App, RuleAction::Allow);
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr, mode);
        ingest->BeginDriverSession(fixture.session.Begin());
        serviceSnapshotCurrent = false;
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 20, {});
        fixture.Publish(request.pid, {L"ServiceA"});
        ServiceSnapshotRaceProbe::pid = request.pid;
        ServiceSnapshotRaceProbe::publish = true;
        IngestWorkProbe::afterPolicyMatch = ServiceSnapshotRaceProbe::Change;
        ingest->FlushVerdicts();
        Check(sentVerdicts.empty() && ingest->waiting() == 1,
              "pending settlement did not recheck the service snapshot version");
        ingest->FlushVerdicts();
        Check(sentVerdicts.size() == 1 &&
                  sentVerdicts.front() == std::pair{uint64_t{20}, pmkext::Verdict::Block} &&
                  !ingest->waiting(), "pending service race lost or duplicated an obligation");
        ingest->EndDriverSession(fixture.session.End());
    }
}

void TestServiceSnapshotDefaults() {
    for (auto mode : {IngestMode::Desktop, IngestMode::Service})
    for (auto policy : {FirewallPolicy::Learning, FirewallPolicy::Block, FirewallPolicy::Allow}) {
        ServiceSnapshotTestScope fixture;
        const AskRequest request = Request(L"C:\\Apps\\service-default.exe", Proto::Udp, 50001);
        fixture.Publish(request.pid, {L"ServiceA"});
        RuleStore rules;
        AddSharedServiceRules(rules, request, RuleScope::Global, RuleAction::Allow, false);
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr, mode, policy);
        ingest->BeginDriverSession(fixture.session.Begin());
        serviceSnapshotCurrent = false;
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 30, {});
        ingest->FlushVerdicts();
        Check(sentVerdicts.empty() && ingest->waiting() == 1,
              "dirty service snapshot was treated as a rule miss for the default policy");
        fixture.Publish(request.pid, {L"ServiceA", L"ServiceB"});
        ingest->FlushVerdicts();
        if (policy == FirewallPolicy::Learning && mode == IngestMode::Desktop) {
            std::vector<AskRequest> pending;
            ingest->TakePending(pending);
            Check(pending.size() == 1 && sentVerdicts.empty(),
                  "fresh unmatched snapshot did not expose the genuine Learning question");
            Check(ingest->AnswerOnce(pending.front().id, RuleAction::Block), "cannot settle test question");
        } else {
            const auto expected = policy == FirewallPolicy::Allow
                ? pmkext::Verdict::PermanentAccept : pmkext::Verdict::Block;
            Check(sentVerdicts.size() == 1 && sentVerdicts.front().second == expected &&
                      !ingest->waiting(), "fresh service miss changed the configured policy default");
        }
        ingest->EndDriverSession(fixture.session.End());

        // Крайние политики и наборы без CondService не зависят от SCM.
        serviceSnapshotCurrent = false;
        for (auto extreme : {FirewallPolicy::AllowAll, FirewallPolicy::BlockAll}) {
            const auto decision = FirewallPolicies::Evaluate(extreme, &rules, request.ToQuery());
            Check(decision.decided && !decision.serviceVersion,
                  "extreme policy unnecessarily waited for service information");
        }
        rules.Clear();
        const auto decision = FirewallPolicies::Evaluate(FirewallPolicy::Allow, &rules, request.ToQuery());
        Check(decision.decided && !decision.serviceVersion,
              "rules without service conditions unnecessarily waited for SCM");
    }
}

void TestServiceSnapshotUnknownOwner() {
    for (bool ambiguous : {false, true}) {
        ServiceSnapshotTestScope fixture;
        AskRequest request = Request(ambiguous ? L"C:\\Apps\\ambiguous-service.exe" : L"", Proto::Udp, 50001);
        request.ownerAmbiguous = ambiguous;
        fixture.Publish(request.pid, {L"ServiceA"});
        RuleStore rules;
        AddSharedServiceRules(rules, request, RuleScope::Global, RuleAction::Allow, false);
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr);
        ingest->BeginDriverSession(fixture.session.Begin());
        serviceSnapshotCurrent = false;
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 40, {});
        Check(sentVerdicts.empty() && ingest->waiting() == 1, "unknown-owner test did not wait for SCM");
        fixture.Publish(request.pid, {L"ServiceA", L"ServiceB"});
        ingest->FlushVerdicts();
        std::vector<AskRequest> pending;
        ingest->TakePending(pending);
        Check(sentVerdicts.size() == 1 && sentVerdicts.front().second == pmkext::Verdict::Drop &&
                  pending.empty() && !ingest->waiting(),
              "SCM deferral exposed an unsafe global Ask for an unknown or ambiguous owner");
        ingest->EndDriverSession(fixture.session.End());
    }
}

void TestServiceSnapshotInterfaceIdentity() {
    ServiceSnapshotTestScope fixture;
    const auto adapter = FilterTestInterface();
    AskRequest request = Request(L"C:\\Apps\\service-interface.exe", Proto::Udp, 50001);
    request.interfaceIndex = adapter.number;
    fixture.Publish(request.pid, {L"ServiceA"});
    RuleStore rules;
    AddSharedServiceRules(rules, request, RuleScope::Global, RuleAction::Allow, false);
    auto ingest = IngestTestAccess::Create();
    ingest->Attach(&rules, nullptr);
    ingest->BeginDriverSession(fixture.session.Begin());
    serviceSnapshotCurrent = false;
    IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 50, {});
    fixture.Publish(request.pid, {L"ServiceA", L"ServiceB"});
    std::vector<AskRequest> pending;
    ingest->TakePending(pending);
    Check(pending.size() == 1 && pending.front().interfaceName &&
              *pending.front().interfaceName == adapter.name && sentVerdicts.empty(),
          "SCM deferral did not retain the original interface name before pending");
    Check(ingest->AnswerOnce(pending.front().id, RuleAction::Block), "cannot settle interface identity test");
    ingest->EndDriverSession(fixture.session.End());
}

struct ServiceProxyMonitoringRaceProbe {
    static inline Ingest* ingest = nullptr;
    static void Connect() {
        IngestWorkProbe::afterPolicyMatch = nullptr;
        ingest->SetServiceProxying(true);
        Check(!serviceMonitoring, "idle proxy kept service monitoring enabled");
        // Настоящий SetMonitoring меняет generation и делает снимок устаревшим.
        serviceSnapshotCurrent = false;
    }
    static void ResumeLocal() {
        IngestWorkProbe::afterPolicyMatch = nullptr;
        ingest->SetServiceProxying(false);
    }
};

void TestServiceProxyMonitoring() {
    for (bool connectDuringMatch : {false, true})
    for (bool resumeLocal : {false, true}) {
        ServiceSnapshotTestScope fixture;
        const AskRequest request = Request(L"C:\\Apps\\late-local-service.exe", Proto::Udp, 50001);
        fixture.Publish(request.pid, {L"ServiceA"});
        RuleStore rules;
        AddSharedServiceRules(rules, request, RuleScope::Global, RuleAction::Allow);
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr, IngestMode::Service);
        ingest->BeginDriverSession(fixture.session.Begin());
        ServiceProxyMonitoringRaceProbe::ingest = ingest.get();
        if (connectDuringMatch) {
            // Подключение опережает парковку уже начатого локального обработчика.
            IngestWorkProbe::afterPolicyMatch = ServiceProxyMonitoringRaceProbe::Connect;
        } else {
            ingest->SetServiceProxying(true);
            Check(!serviceMonitoring && !ingest->waiting() && !serviceRefreshRequested,
                  "idle proxy started unnecessary service monitoring or refresh");
            serviceSnapshotCurrent = false;
        }
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 21, {});
        Check(serviceMonitoring && ingest->waiting() == 1 && sentVerdicts.empty() &&
                  serviceRefreshRequested == 1,
              "late local request did not restart SCM before requesting a fresh snapshot");
        ingest->FlushVerdicts();
        Check(serviceMonitoring && ingest->waiting() == 1 && sentVerdicts.empty(),
              "proxy stopped SCM while a local request still needed a fresh snapshot");

        fixture.Publish(request.pid, {L"ServiceA"});
        ServiceSnapshotRaceProbe::pid = request.pid;
        ServiceSnapshotRaceProbe::publish = true;
        IngestWorkProbe::afterPolicyMatch = ServiceSnapshotRaceProbe::Change;
        ingest->FlushVerdicts();
        Check(serviceMonitoring && ingest->waiting() == 1 && sentVerdicts.empty(),
              "SCM race stopped monitoring before the pending verdict could be committed");
        if (resumeLocal)
            IngestWorkProbe::afterPolicyMatch = ServiceProxyMonitoringRaceProbe::ResumeLocal;
        ingest->FlushVerdicts();
        Check(!ingest->waiting() && serviceMonitoring == resumeLocal && sentVerdicts.size() == 1 &&
                  sentVerdicts.front() == std::pair{uint64_t{21}, pmkext::Verdict::Block},
              "last local verdict kept proxy monitoring active or stopped the restored local route");

        ingest->SetServiceProxying(true);
        Check(!serviceMonitoring, "idle proxy restart retained service monitoring");
        serviceSnapshotCurrent = false;
        IngestTestAccess::ReceivePacket(*ingest, fixture.session, request, 22, {});
        Check(serviceMonitoring && ingest->waiting() == 1,
              "second late request did not retain its temporary SCM monitor");
        ingest->EndDriverSession(fixture.session.End());
        Check(!serviceMonitoring && !ingest->waiting() && sentVerdicts.size() == 1,
              "ending the driver session retained a proxy monitor or answered an obsolete request");
        ServiceProxyMonitoringRaceProbe::ingest = nullptr;
        ingest->Detach();
    }
}

struct DesktopConnectionBarrierProbe {
    static inline HANDLE paused = nullptr;
    static void Paused() { SetEvent(paused); }
};

void TestDesktopConnectionBarrier() {
    using Event = pipe_transport::UniqueHandle;
    IngestWorkProbe::ResetDesktopConnections();
    DesktopConnectionAttempt host, ndis;
    Event paused{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Event handedOff{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Event entering{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Event connected{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Check(paused.IsValid() && handedOff.IsValid() && entering.IsValid() && connected.IsValid(),
          "cannot create connection barrier test events");
    DesktopConnectionBarrierProbe::paused = paused.Get();
    bool acknowledged = false;
    std::thread handoff([&] {
        IngestWorkProbe::onConnectionsPaused = DesktopConnectionBarrierProbe::Paused;
        acknowledged = portmaster_service_process_locally();
        IngestWorkProbe::onConnectionsPaused = nullptr;
        SetEvent(handedOff.Get());
    });
    const bool pausedInTime = WaitForSingleObject(paused.Get(), 5000) == WAIT_OBJECT_0;
    std::thread next([&] {
        SetEvent(entering.Get());
        DesktopConnectionAttempt attempt;
        if (attempt) SetEvent(connected.Get());
    });
    WaitForSingleObject(entering.Get(), 5000);
    const bool noLateConnection = WaitForSingleObject(connected.Get(), 100) == WAIT_TIMEOUT;
    host.Finish();
    const bool waitsForBoth = WaitForSingleObject(handedOff.Get(), 100) == WAIT_TIMEOUT;
    ndis.Finish();
    const bool completed = WaitForSingleObject(handedOff.Get(), 5000) == WAIT_OBJECT_0;
    const bool stillPaused = WaitForSingleObject(connected.Get(), 100) == WAIT_TIMEOUT;
    portmaster_resume_connections();
    handoff.join();
    next.join();
    Check(pausedInTime && noLateConnection && waitsForBoth && completed && acknowledged &&
              stillPaused && WaitForSingleObject(connected.Get(), 0) == WAIT_OBJECT_0,
          "handoff missed an in-flight connection or allowed a late session");

    // Остановка должна разбудить заблокированную попытку, но не разрешить сессию.
    Check(portmaster_service_process_locally(), "cannot pause an idle connection gate");
    bool started = true;
    std::thread stopping([&] { DesktopConnectionAttempt attempt; started = bool(attempt); });
    portmaster_stop();
    stopping.join();
    Check(!started, "transport stop admitted a waiting connection attempt");
    IngestWorkProbe::ResetDesktopConnections();
}

struct ServiceProxyHandoffProbe {
    RuleStore& writer;
    RuleStore& service;
    ServiceSnapshotTestScope& fixture;
    const AskRequest& request;
    bool host;
    bool pending;
    uint64_t finalVersion = 0;
    static inline ServiceProxyHandoffProbe* active = nullptr;

    static void Stage(unsigned phase) {
        auto& probe = *active;
        if (phase == 0 && probe.host) {
            if (probe.pending) {
                Check(serviceMonitoring && Ingest::Instance().waiting() == 1,
                      "desktop connection stopped SCM while a local verdict was pending");
                probe.fixture.Publish(probe.request.pid, {L"ServiceA", L"ServiceB"});
                Ingest::Instance().FlushVerdicts();
                Check(!Ingest::Instance().waiting() && sentVerdicts.size() == 1 &&
                          sentVerdicts.front().second == pmkext::Verdict::Block,
                      "local SCM request was lost or never settled after desktop connected");
            }
            Check(!serviceMonitoring, "desktop connection retained SCM without local pending requests");
        }
        if (phase == 1) {
            if (probe.host) {
                Ingest::Instance().FlushVerdicts();
                Check(serviceMonitoring, "handoff did not retain SCM for the restored local route");
            }
            Check(probe.service.Count() == 2, "handoff did not load the initial rules");
            Check(RulePresets::ApplyGenerated(probe.writer, RulePresets::GenerateIgmp()) == 2,
                  "cannot save the late IGMP rules after handoff");
            Check(probe.service.Count() == 2, "service unexpectedly shares desktop rule memory");
        }
        if (phase == 2) {
            Check(probe.service.Count() == 4 && probe.service.PostApps().size() == 2,
                  "disconnect after handoff retained stale service rules");
            probe.finalVersion = probe.service.version();
        }
        if (phase == 3)
            Check(probe.service.version() == probe.finalVersion,
                  "duplicate disconnect reloaded service rules a second time");
    }
};

void TestServiceProxyHandoff() {
    for (auto [host, pending] : {std::pair{true, true}, std::pair{true, false}, std::pair{false, false}}) {
        ServiceSnapshotTestScope fixture;
        wchar_t directory[MAX_PATH]{}, path[MAX_PATH]{};
        Check(GetTempPathW(MAX_PATH, directory) && GetTempFileNameW(directory, L"fxh", 0, path),
              "cannot create isolated handoff database");
        struct Cleanup {
            const wchar_t* path;
            ~Cleanup() {
                for (const wchar_t* suffix : {L"", L"-wal", L"-shm"})
                    DeleteFileW((std::wstring(path) + suffix).c_str());
            }
        } cleanup{path};
        RuleStore writer, service;
        std::wstring error;
        Check(writer.AttachDatabase(path, error), "cannot attach handoff rules database");
        const AskRequest request = Request(L"C:\\Apps\\service-handoff.exe", Proto::Udp, 50001);
        AddSharedServiceRules(writer, request, RuleScope::Global, RuleAction::Allow);
        Check(service.LoadOnce(path, error), "cannot load initial handoff rules");
        Ingest::Instance().Attach(&service, nullptr, IngestMode::Service);
        Ingest::Instance().BeginDriverSession(fixture.session.Begin());
        serviceMonitoring = true;
        if (pending) {
            fixture.Publish(request.pid, {L"ServiceA"});
            serviceSnapshotCurrent = false;
            IngestTestAccess::ReceivePacket(Ingest::Instance(), fixture.session, request, 88, {});
            Check(Ingest::Instance().waiting() == 1 && sentVerdicts.empty(),
                  "handoff test did not park a local SCM request");
        }
        ServiceProxyHandoffProbe probe{writer, service, fixture, request, host, pending};
        ServiceProxyHandoffProbe::active = &probe;
        if (host) IngestWorkProbe::ServiceProxyHandoff(path, ServiceProxyHandoffProbe::Stage);
        else IngestWorkProbe::NdisServiceProxyHandoff(path, ServiceProxyHandoffProbe::Stage);
        ServiceProxyHandoffProbe::active = nullptr;
        Ingest::Instance().EndDriverSession(fixture.session.End());
        Ingest::Instance().Detach();
    }
}

} // namespace
