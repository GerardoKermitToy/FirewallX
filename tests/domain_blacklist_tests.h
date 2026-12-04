#pragma once
#include <filesystem>
#include <fstream>
#include <optional>
#include "quic_initial_fixtures.h"

namespace {

void TestBlacklistIndex() {
    DomainBlacklist::Index index;
    size_t invalidLine = 0;
    Check(index.Parse(L"# comment\r\n  ExAmPlE.CoM \r\n*.sub.example.com\n"
                      L"пример.рф\n*.ПРИМЕР.РФ\n\n # comment\n", invalidLine),
          "valid blacklist was rejected");
    for (const auto* domain : {L"example.com", L"EXAMPLE.COM.", L"a.sub.example.com",
                               L"b.a.sub.example.com", L"пример.рф", L"ПРИМЕР.РФ.",
                               L"xn--e1afmkfd.xn--p1ai", L"a.ПРИМЕР.РФ",
                               L"a.b.xn--e1afmkfd.xn--p1ai"})
        Check(index.Contains(domain), "blacklist lost an exact, wildcard or IDN match");
    for (const auto* domain : {L"", L"other.com", L"a.example.com", L"sub.example.com",
                               L"evilexample.com", L"evilsub.example.com", L"example.com.evil",
                               L"a..sub.example.com", L"[::1]"})
        Check(!index.Contains(domain), "blacklist matched a different domain or wildcard root");
    for (const auto* invalid : {L"example.com\nhttps://other.com", L"# comment\n*example.com",
                               L"example.com\n*.*.example.com", L"example.com\n-invalid.com"}) {
        Check(!index.Parse(invalid, invalidLine) && invalidLine == 2 && index.Contains(L"example.com"),
              "invalid blacklist replaced the active index or reported a wrong line");
    }
    Check(index.Parse(L"*.пример.рф", invalidLine) && !index.Contains(L"пример.рф") &&
          index.Contains(L"a.xn--e1afmkfd.xn--p1ai"), "IDN wildcard included its root");
    std::wstring large;
    for (size_t i = 0; i < 25000; ++i) large += L"site" + std::to_wstring(i) + L".example.net\n";
    Check(index.Parse(large, invalidLine), "large blacklist parse failed");
    for (int i = 0; i < 2000; ++i)
        Check(index.Contains(L"SITE24999.EXAMPLE.NET") && !index.Contains(L"site25000.example.net"),
              "large blacklist lookup is incorrect");
    Check(index.Parse(L"# empty\n", invalidLine) && !index.Contains(L"example.com"),
          "empty blacklist retained old entries");
}

struct BlacklistFileGuard {
    const std::filesystem::path path{DomainBlacklist::Path()};
    std::optional<std::string> original;
    const bool enabled = DomainBlacklist::Enabled();

    std::string Read() const {
        std::ifstream file(path, std::ios::binary);
        Check(file.is_open(), "cannot read blacklist test file");
        return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    }
    void Write(const std::string& bytes) const {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        Check(file.good(), "cannot write blacklist test file");
    }
    BlacklistFileGuard() {
        if (std::filesystem::exists(path)) original = Read();
    }
    ~BlacklistFileGuard() {
        if (original) {
            std::ofstream file(path, std::ios::binary | std::ios::trunc);
            file.write(original->data(), static_cast<std::streamsize>(original->size()));
        } else {
            std::error_code error;
            std::filesystem::remove(path, error);
        }
        std::wstring text;
        size_t invalidLine = 0;
        DomainBlacklist::Reload(text, invalidLine);
        DomainBlacklist::SetEnabled(enabled);
    }
};

template <class Fixed>
void TestQuicBlacklist(pmkext::Verdict terminalVerdict,
                       IngestMode mode = IngestMode::Desktop) {
    const auto decode = [](std::string_view hex) {
        const auto digit = [](char c) -> uint8_t {
            return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
        };
        std::vector<uint8_t> bytes;
        for (size_t i = 0; i < hex.size(); i += 2)
            bytes.push_back(static_cast<uint8_t>((digit(hex[i]) << 4) | digit(hex[i + 1])));
        return bytes;
    };
    const auto complete = decode(BlacklistFixtures::kQuicComplete);
    const auto first = decode(BlacklistFixtures::kQuicFirst);
    const auto last = decode(BlacklistFixtures::kQuicLast);
    for (bool split : {false, true})
    for (int answer = 0; answer < 3; ++answer) {
        if (answer == 2 && split) continue;
        if (mode == IngestMode::Service && answer != 0) continue;
        const bool pending = answer != 0;
        DriverVerdictSession session;
        captureSession = &session;
        sentVerdicts.clear();
        RuleStore rules;
        Rule allow;
        allow.scope = RuleScope::Global;
        allow.conds = CondNone;
        allow.action = RuleAction::Allow;
        if (!pending) rules.Add(allow);
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr, mode);
        ingest->BeginDriverSession(session.Begin());
        auto event = IngestOptimization::Event<Fixed>(443, 17);
        uint64_t id = 0;
        const auto receive = [&](const std::vector<uint8_t>& payload, pmkext::Verdict expected) {
            event.external_connection_id = ++id;
            const auto packet = IngestOptimization::Packet(event, 0, payload);
            IngestOptimization::Receive(*ingest, event, packet);
            if (pending) {
                std::vector<AskRequest> requests;
                ingest->TakePending(requests);
                Check(requests.size() == 1, "QUIC Initial was not parked");
                if (answer == 2) {
                    Check(ingest->AnswerOnce(requests.front().id, RuleAction::Allow),
                          "one-shot QUIC Initial was not answered");
                } else {
                    const uint64_t ruleId = rules.Add(allow);
                    Check(ingest->FlushVerdicts() == 1, "pending QUIC Initial was not answered");
                    Check(rules.Remove(ruleId), "QUIC allow rule cleanup failed");
                }
            }
            Check(sentVerdicts.size() == id && sentVerdicts.back() == std::pair{id, expected},
                  "QUIC Initial received an incorrect blacklist verdict");
        };
        if (split) {
            receive(first, mode == IngestMode::Service && !DomainBlacklist::Enabled()
                ? terminalVerdict : pmkext::Verdict::Accept);
            receive(last, terminalVerdict);
        } else {
            receive(complete, terminalVerdict);
        }
        Check(ingest->waiting() == 0 && ingest->calls() == ingest->answered(),
              "QUIC blacklist lost a driver obligation");
        ingest->EndDriverSession(session.End());
        captureSession = nullptr;
    }
}

void TestServiceDomainBlacklist() {
    BlacklistFileGuard file;
    const FirewallPolicy savedPolicy = FirewallPolicySetting::Load();
    Check(DomainBlacklist::SetEnabled(false), "cannot reset service blacklist state");
    file.Write(WideToUtf8(L"example.com\n*.example.org\nпример.рф\n"));
    // Настройка изменена другим процессом, а GUI и Reload списка не запускались.
    Check(Settings::SetBool(Settings::Key::kDomainBlacklistEnabled, true) &&
          FirewallPolicySetting::Save(FirewallPolicy::AllowAll),
          "cannot save standalone service settings");
    RuleStore rules;
    auto ingest = IngestTestAccess::Create();
    ingest->Attach(&rules, nullptr, IngestMode::Service, FirewallPolicySetting::Load());
    Check(DomainBlacklist::Enabled() && DomainBlacklist::IsBlocked(L"EXAMPLE.COM") &&
          DomainBlacklist::IsBlocked(L"a.b.example.org") &&
          DomainBlacklist::IsBlocked(L"xn--e1afmkfd.xn--p1ai"),
          "service startup did not load blacklist and enabled setting without GUI");

    TestTlsConnectionLabels(pmkext::Verdict::Block, false, IngestMode::Service);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV4>(
        pmkext::Verdict::Block, "EXAMPLE.COM", IngestMode::Service);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV6>(
        pmkext::Verdict::Block, "a.b.EXAMPLE.ORG", IngestMode::Service);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV4>(
        pmkext::Verdict::Block, WideToUtf8(L"ПРИМЕР.РФ"), IngestMode::Service);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV6>(
        pmkext::Verdict::PermanentAccept, "example.org", IngestMode::Service);
    TestQuicBlacklist<pmkext::ConnectionFixedV4>(pmkext::Verdict::Block, IngestMode::Service);
    TestQuicBlacklist<pmkext::ConnectionFixedV6>(pmkext::Verdict::Block, IngestMode::Service);

    const FlowKey tlsKey = Request(L"C:\\Apps\\service-sni.exe", Proto::Tcp, 443).key;
    FlowKey quicKey = tlsKey;
    quicKey.proto = Proto::Udp;
    const ULONGLONG expiredAt = GetTickCount64() - Ingest::kTlsAssemblyTtlMs - 1000;
    IngestTestAccess::TouchExpiryQueues(*ingest, 1, tlsKey, expiredAt);
    IngestTestAccess::AddQuicState(*ingest, quicKey, expiredAt);
    ingest->ExpireSniAssemblies();
    Check(!IngestTestAccess::HasTlsAssembly(*ingest, tlsKey) &&
          !IngestTestAccess::HasQuicState(*ingest, quicKey),
          "service retained idle TLS or QUIC assembly without GUI timer");

    DriverVerdictSession session;
    captureSession = &session;
    sentVerdicts.clear();
    ingest->BeginDriverSession(session.Begin());
    auto event = IngestOptimization::Event<pmkext::ConnectionFixedV4>(80);
    const auto receive = [&](std::string_view host, pmkext::Verdict expected) {
        ++event.external_connection_id;
        const std::string request = "GET / HTTP/1.1\r\nHost: " + std::string(host) + "\r\n\r\n";
        const auto* bytes = reinterpret_cast<const uint8_t*>(request.data());
        const auto packet = IngestOptimization::Packet(event, 0x018, {bytes, request.size()});
        const size_t before = sentVerdicts.size();
        IngestOptimization::Receive(*ingest, event, packet);
        Check(sentVerdicts.size() == before + 1 && sentVerdicts.back().second == expected &&
              ingest->waiting() == 0, "service blacklist reload retained a stale domain verdict");
    };
    receive("example.com", pmkext::Verdict::Block);
    Check(Settings::SetBool(Settings::Key::kDomainBlacklistEnabled, false) &&
          ingest->ReloadServiceRules(L":memory:") && !DomainBlacklist::Enabled(),
          "service did not reload disabled blacklist setting after GUI disconnect");
    receive("example.com", pmkext::Verdict::PermanentAccept);
    file.Write("other.example\n");
    Check(Settings::SetBool(Settings::Key::kDomainBlacklistEnabled, true) &&
          ingest->ReloadServiceRules(L":memory:") && DomainBlacklist::Enabled(),
          "service did not reload enabled blacklist setting after GUI disconnect");
    receive("example.com", pmkext::Verdict::PermanentAccept);
    receive("other.example", pmkext::Verdict::Block);
    file.Write("https://invalid.example\n");
    Check(ingest->ReloadServiceRules(L":memory:"), "invalid blacklist prevented rules reload");
    receive("other.example", pmkext::Verdict::Block);
    ingest->EndDriverSession(session.End());
    captureSession = nullptr;

    Check(DomainBlacklist::SetEnabled(false), "cannot disable standalone service blacklist");
    TestTlsConnectionLabels(pmkext::Verdict::PermanentAccept, false, IngestMode::Service);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV4>(
        pmkext::Verdict::PermanentAccept, "other.example", IngestMode::Service);
    TestQuicBlacklist<pmkext::ConnectionFixedV4>(
        pmkext::Verdict::PermanentAccept, IngestMode::Service);
    Check(FirewallPolicySetting::Save(savedPolicy), "cannot restore saved policy after service tests");
}

void TestDomainBlacklist() {
    TestBlacklistIndex();
    BlacklistFileGuard file;
    size_t invalidLine = 0;
    const std::wstring source = L"пример.рф\n*.example.org\r\nexample.com\ngoogle.com\n";
    const std::string utf8 = WideToUtf8(source);
    std::string le = "\xFF\xFE", be = "\xFE\xFF";
    for (wchar_t c : source) {
        le += static_cast<char>(c & 255);
        le += static_cast<char>(c >> 8);
        be += static_cast<char>(c >> 8);
        be += static_cast<char>(c & 255);
    }
    for (const auto& bytes : {utf8, std::string("\xEF\xBB\xBF") + utf8, le, be}) {
        file.Write(bytes);
        std::wstring text;
        Check(DomainBlacklist::Reload(text, invalidLine) == ERROR_SUCCESS && text == source,
              "blacklist encoding or line endings were read incorrectly");
        Check(DomainBlacklist::SetEnabled(true) &&
              Settings::GetBool(Settings::Key::kDomainBlacklistEnabled, false) &&
              DomainBlacklist::IsBlocked(L"XN--E1AFMKFD.XN--P1AI") &&
              DomainBlacklist::IsBlocked(L"a.b.example.org") &&
              !DomainBlacklist::IsBlocked(L"example.org"), "loaded blacklist lookup failed");
        Check(DomainBlacklist::Save(text, invalidLine) == ERROR_SUCCESS && file.Read() == bytes,
              "blacklist save changed the original encoding, BOM or line endings");
        Check(DomainBlacklist::Save(L"example.com\nhttps://wrong", invalidLine) == ERROR_INVALID_DATA &&
              invalidLine == 2 && file.Read() == bytes && DomainBlacklist::IsBlocked(L"пример.рф"),
              "invalid blacklist save modified the file or active index");
    }
    Check(DomainBlacklist::SetEnabled(false) && !DomainBlacklist::IsBlocked(L"example.com"),
          "disabled blacklist still blocks domains");
    TestTlsConnectionLabels();
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV4>();
    TestQuicBlacklist<pmkext::ConnectionFixedV4>(pmkext::Verdict::PermanentAccept);
    Check(DomainBlacklist::SetEnabled(true), "cannot enable blacklist for packet tests");
    TestTlsConnectionLabels(pmkext::Verdict::Block);
    TestTlsConnectionLabels(pmkext::Verdict::Block, true);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV4>(pmkext::Verdict::Block);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV6>(pmkext::Verdict::Block);
    TestQuicBlacklist<pmkext::ConnectionFixedV4>(pmkext::Verdict::Block);
    TestQuicBlacklist<pmkext::ConnectionFixedV6>(pmkext::Verdict::Block);
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV4>(
        pmkext::Verdict::Block, "XN--E1AFMKFD.XN--P1AI");
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV6>(
        pmkext::Verdict::Block, WideToUtf8(L"ПРИМЕР.РФ"));
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV4>(
        pmkext::Verdict::Block, "a.b.EXAMPLE.ORG");
    IngestOptimization::HttpConnectionLabels<pmkext::ConnectionFixedV6>(
        pmkext::Verdict::PermanentAccept, "example.org");

    // DNS не меняет разрешающий verdict, даже когда его имя находится в списке.
    for (const auto mode : {IngestMode::Desktop, IngestMode::Service})
    for (uint16_t port : {uint16_t{53}, uint16_t{5353}, uint16_t{5355}}) {
        DriverVerdictSession session;
        captureSession = &session;
        sentVerdicts.clear();
        RuleStore rules;
        Rule allow;
        allow.scope = RuleScope::Global;
        allow.conds = CondNone;
        allow.action = RuleAction::Allow;
        const uint64_t ruleId = rules.Add(allow);
        auto ingest = IngestTestAccess::Create();
        ingest->Attach(&rules, nullptr, mode);
        ingest->BeginDriverSession(session.Begin());
        auto event = IngestOptimization::Event<pmkext::ConnectionFixedV4>(port, 17);
        event.external_connection_id = 1;
        const std::vector<uint8_t> query{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
        const auto packet = IngestOptimization::Packet(event, 0, query);
        IngestOptimization::Receive(*ingest, event, packet);
        Check(sentVerdicts.size() == 1 && sentVerdicts.back().second == pmkext::Verdict::PermanentAccept,
              "blacklist blocked immediate DNS traffic");
        if (mode == IngestMode::Desktop) {
            Check(rules.Remove(ruleId), "cannot park blacklist DNS test");
            event.external_connection_id = 2;
            IngestOptimization::Receive(*ingest, event, packet);
            std::vector<AskRequest> pending;
            ingest->TakePending(pending);
            Check(pending.size() == 1 && ingest->AnswerOnce(pending.front().id, RuleAction::Allow) &&
                  sentVerdicts.size() == 2 && sentVerdicts.back().second == pmkext::Verdict::PermanentAccept,
                  "blacklist blocked pending DNS traffic");
        }
        ingest->EndDriverSession(session.End());
        captureSession = nullptr;
    }

    file.Write("https://invalid.example\n");
    std::wstring text;
    Check(DomainBlacklist::Reload(text, invalidLine) == ERROR_INVALID_DATA && invalidLine == 1 &&
          text == L"https://invalid.example\n" && DomainBlacklist::IsBlocked(L"пример.рф"),
          "invalid file replaced active blacklist or was unavailable for editing");
    file.Write(std::string("\xFF", 1));
    Check(DomainBlacklist::Reload(text, invalidLine) == ERROR_NO_UNICODE_TRANSLATION &&
          DomainBlacklist::IsBlocked(L"пример.рф"), "invalid UTF-8 replaced the active blacklist");
    Check(std::filesystem::remove(file.path) &&
          DomainBlacklist::Reload(text, invalidLine) == ERROR_SUCCESS && text.empty() &&
          !DomainBlacklist::IsBlocked(L"example.com"), "missing blacklist was not treated as empty");
}

} // безымянное пространство имён
