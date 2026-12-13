#pragma once

namespace {

struct ServiceSnapshotTestScope {
    DriverVerdictSession session;
    bool displayEnabled = FlowStore::Instance().enabled();
    ServiceSnapshotTestScope() {
        captureSession = &session;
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

} // namespace
