#pragma once
#include "duplex_pipe/pipe_transport.h"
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
    const bool ip;
    const std::filesystem::path path;
    std::optional<std::string> original;
    const bool enabled;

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
    explicit BlacklistFileGuard(bool ipList = false)
        : ip(ipList), path(ip ? IpBlacklist::Path() : DomainBlacklist::Path()),
          enabled(ip ? IpBlacklist::Enabled() : DomainBlacklist::Enabled()) {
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
        if (ip) {
            IpBlacklist::Reload();
            IpBlacklist::SetEnabled(enabled);
        } else {
            std::wstring text;
            size_t invalidLine = 0;
            DomainBlacklist::Reload(text, invalidLine);
            DomainBlacklist::SetEnabled(enabled);
        }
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

void TestIpBlacklistFiles() {
    BlacklistFileGuard file(true);
    Check(file.path.filename() == L"blacklist_ip.txt", "incorrect IP blacklist path");
    const std::wstring source = L"# список адресов\n198.51.100.0/25\r\n198.51.100.128/25\n"
        L"198.51.100.20\n203.0.113.5-203.0.113.12\n2001:db8::/65\n2001:db8:0:0:8000::/65\n"
        L"2001:db9::5-2001:db9::c\ninvalid line\n";
    const std::string utf8 = WideToUtf8(source);
    std::string le = "\xFF\xFE", be = "\xFE\xFF";
    for (wchar_t c : source) {
        le += static_cast<char>(c & 255); le += static_cast<char>(c >> 8);
        be += static_cast<char>(c >> 8); be += static_cast<char>(c & 255);
    }
    for (const auto& bytes : {utf8, std::string("\xEF\xBB\xBF") + utf8, le, be}) {
        file.Write(bytes);
        std::wstring text;
        Check(IpBlacklist::Reload(&text) == ERROR_SUCCESS && text == source,
              "IP blacklist editor did not preserve Unicode text");
        Check(IpBlacklist::SetEnabled(true) &&
              Settings::GetBool(Settings::Key::kIpBlacklistEnabled, false),
              "IP blacklist setting was not saved");
        for (const wchar_t* address : {L"198.51.100.0", L"198.51.100.20", L"198.51.100.255",
                 L"203.0.113.5", L"203.0.113.12", L"2001:db8::", L"2001:db8::20",
                 L"2001:db8::ffff:ffff:ffff:ffff", L"2001:db9::5", L"2001:db9::c"})
            Check(IpBlacklist::IsBlocked(Ip(address)), "IP blacklist lost an address or range boundary");
        for (const wchar_t* address : {L"198.51.99.255", L"198.51.101.0", L"203.0.113.4",
                 L"203.0.113.13", L"2001:db7::1", L"2001:db8:0:1::", L"2001:db9::4", L"2001:db9::d"})
            Check(!IpBlacklist::IsBlocked(Ip(address)), "IP blacklist matched outside an imported range");
        Check(IpBlacklist::Save(text) == ERROR_SUCCESS && file.Read() == bytes,
              "IP blacklist save changed its encoding or contents");
        Check(IpBlacklist::Reload() == ERROR_SUCCESS && IpBlacklist::IsBlocked(Ip(L"198.51.100.20")) &&
              IpBlacklist::IsBlocked(Ip(L"2001:db8::20")), "headless IP file importer differs from the editor");
    }
    Check(IpBlacklist::SetEnabled(false) && !IpBlacklist::IsBlocked(Ip(L"198.51.100.20")),
          "disabled IP blacklist still blocks traffic");
    Check(IpBlacklist::SetEnabled(true), "cannot enable IP blacklist");
    for (bool ipv6 : {false, true}) {
        file.Write(ipv6 ? "::/0\n" : "0.0.0.0/0\n");
        Check(IpBlacklist::Reload() == ERROR_SUCCESS &&
              IpBlacklist::IsBlocked(Ip(L"198.51.100.20")) == !ipv6 &&
              IpBlacklist::IsBlocked(Ip(L"2001:db8::20")) == ipv6,
              "an empty IP-family index behaved as an unrestricted address condition");
    }
    std::string large;
    for (unsigned i = 0; i < 8192; ++i)
        large += "10." + std::to_string(i / 256) + "." + std::to_string(i % 256) + ".10\n";
    file.Write(large);
    Check(IpBlacklist::Reload() == ERROR_SUCCESS, "large IP blacklist failed to load");
    const IpAddr last = Ip(L"10.31.255.10"), outside = Ip(L"10.31.255.11");
    for (int i = 0; i < 2000; ++i)
        Check(IpBlacklist::IsBlocked(last) && !IpBlacklist::IsBlocked(outside),
              "binary IP blacklist lookup returned a wrong result");
    HANDLE held = CreateFileW(file.path.c_str(), GENERIC_READ, 0, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(held != INVALID_HANDLE_VALUE, "cannot lock IP blacklist test file");
    const DWORD reloadError = IpBlacklist::Reload();
    const DWORD saveError = IpBlacklist::Save(L"203.0.113.1\n");
    CloseHandle(held);
    Check(reloadError != ERROR_SUCCESS && saveError != ERROR_SUCCESS &&
          IpBlacklist::IsBlocked(last) && file.Read() == large,
          "an IP blacklist I/O error replaced the active index or file");
    Check(std::filesystem::remove(file.path), "cannot remove IP blacklist test file");
    std::wstring text = L"old contents";
    Check(IpBlacklist::Reload(&text) == ERROR_SUCCESS && text.empty() &&
          !IpBlacklist::IsBlocked(last) && !IpBlacklist::IsBlocked(Ip(L"2001:db8::20")),
          "missing IP blacklist retained stale addresses");
    Check(IpBlacklist::Save(L"") == ERROR_SUCCESS && file.Read().empty(),
          "IP blacklist editor could not create an empty file");
}

struct IpBlacklistMatchProbe {
    static inline size_t calls = 0;
    static void Match() { ++calls; }
};

template <class Fixed>
void TestIpBlacklistDriver(IngestMode mode, FirewallPolicy policy) {
    constexpr bool ndis = requires(Fixed e) { e.id; };
    const auto source = ndis ? TrafficSource::Ndis : TrafficSource::Host;
    Check(IpBlacklist::SetEnabled(false), "cannot reset IP blacklist flag");
    RuleStore rules;
    Rule allow;
    allow.scope = RuleScope::Global;
    allow.conds = CondNone;
    allow.action = RuleAction::Allow;
    rules.Add(allow);
    const auto adapter = FilterTestInterface();
    allow.scope = RuleScope::Interface;
    allow.appPath = adapter.name;
    rules.Add(allow);
    auto ingest = IngestTestAccess::Create(source);
    ingest->Attach(&rules, nullptr, mode, policy);
    DriverVerdictSession session;
    if constexpr (ndis) ndisCaptureSession = &session;
    else captureSession = &session;
    sentVerdicts.clear();
    ndisVerdicts.clear();
    ingest->BeginDriverSession(session.Begin());
    const size_t hostClears = driverCacheClears, guestClears = ndisDriverCacheClears;
    uint64_t id = 0;
    for (uint8_t proto : {uint8_t{6}, uint8_t{17}})
    for (uint8_t direction : {uint8_t{0}, uint8_t{1}}) {
        Fixed event{};
        event.interface_index = adapter.number;
        event.direction = direction;
        event.protocol = proto;
        event.payload_layer = 3;
        event.local_port = 41000;
        event.remote_port = 12345;
        if constexpr (!ndis) event.process_id = GetCurrentProcessId();
        const auto local = Ip(sizeof(event.local_ip) == 4 ? L"192.0.2.10" : L"2001:db8:1::10");
        const auto remote = Ip(sizeof(event.remote_ip) == 4 ? L"198.51.100.20" : L"2001:db8::20");
        const auto outside = Ip(sizeof(event.remote_ip) == 4 ? L"203.0.113.20" : L"2001:db9::20");
        std::copy_n(local.b, sizeof(event.local_ip), event.local_ip);
        std::copy_n(remote.b, sizeof(event.remote_ip), event.remote_ip);
        const auto receive = [&](bool blocked) {
            ++id;
            if constexpr (ndis) {
                event.id = id;
                ingest->HandleNdis(event, nullptr, 0);
                Check(ndisVerdicts.size() == id && ndisVerdicts.back().first == id &&
                      ndisVerdicts.back().second == (blocked
                        ? firewallxndisfilter::Client::Verdict::Block
                        : firewallxndisfilter::Client::Verdict::PermanentAccept) && sentVerdicts.empty(),
                      "NDIS IP blacklist returned a wrong verdict or used the host transport");
            } else {
                event.external_connection_id = id;
                IngestOptimization::Receive(*ingest, event, {});
                Check(sentVerdicts.size() == id && sentVerdicts.back() == std::pair{id, blocked
                        ? pmkext::Verdict::Block : pmkext::Verdict::PermanentAccept} && ndisVerdicts.empty(),
                      "host IP blacklist returned a wrong verdict or used the NDIS transport");
            }
        };
        const bool policyBlock = policy == FirewallPolicy::BlockAll;
        Check(IpBlacklist::SetEnabled(false), "cannot disable IP blacklist for cache warmup");
        receive(policyBlock);
        receive(policyBlock);
        Check(IpBlacklist::SetEnabled(true), "cannot enable IP blacklist over an allow cache");
        IpBlacklistMatchProbe::calls = 0;
        IngestWorkProbe::beforePolicyMatch = IpBlacklistMatchProbe::Match;
        receive(true);
        IngestWorkProbe::beforePolicyMatch = nullptr;
        Check(IpBlacklistMatchProbe::calls == 0,
              "IP blacklist did not run before interface rules and policy matching");
        std::copy_n(outside.b, sizeof(event.remote_ip), event.remote_ip);
        receive(policyBlock);
        std::copy_n(remote.b, sizeof(event.remote_ip), event.remote_ip);
        Check(IpBlacklist::SetEnabled(false), "cannot disable IP blacklist after a block");
        receive(policyBlock);
    }
    Check(ingest->waiting() == 0 && ingest->calls() == ingest->answered(),
          "IP blacklist lost a driver verdict obligation");
    Check(driverCacheClears == hostClears && ndisDriverCacheClears == guestClears,
          "IP blacklist flag unexpectedly cleared driver caches");
    ingest->EndDriverSession(session.End());
    if constexpr (ndis) ndisCaptureSession = nullptr;
    else captureSession = nullptr;
}

void TestIpBlacklistPending() {
    for (TrafficSource source : {TrafficSource::Host, TrafficSource::Ndis})
    for (bool once : {false, true}) {
        Check(IpBlacklist::SetEnabled(false), "cannot disable IP blacklist before parking");
        RuleStore rules;
        auto ingest = IngestTestAccess::Create(source);
        ingest->Attach(&rules, nullptr);
        DriverVerdictSession session;
        if (source == TrafficSource::Ndis) ndisCaptureSession = &session;
        else captureSession = &session;
        sentVerdicts.clear();
        ndisVerdicts.clear();
        ingest->BeginDriverSession(session.Begin());
        AskRequest request = Request(L"C:\\Apps\\ip-blacklist-pending.exe", Proto::Udp, 12345);
        request.key.source = source;
        AskRequestId pending = IngestTestAccess::Park(*ingest, session, request, {1});
        pending.source = source;
        Check(IpBlacklist::SetEnabled(true), "cannot enable IP blacklist for pending traffic");
        if (once) Check(ingest->AnswerOnce(pending, RuleAction::Allow), "cannot answer IP blacklist pending");
        else Check(ingest->FlushVerdicts() == 1, "IP blacklist did not settle pending without a rule");
        if (source == TrafficSource::Ndis)
            Check(ndisVerdicts.size() == 1 && ndisVerdicts.front().second ==
                    firewallxndisfilter::Client::Verdict::Block && sentVerdicts.empty(),
                  "pending NDIS traffic bypassed the IP blacklist");
        else Check(sentVerdicts.size() == 1 && sentVerdicts.front().second == pmkext::Verdict::Block &&
                   ndisVerdicts.empty(), "one-shot or pending host traffic bypassed the IP blacklist");
        Check(!ingest->IsPending(pending) && ingest->waiting() == 0,
              "IP blacklist left a settled request in pending");
        ingest->EndDriverSession(session.End());
        captureSession = nullptr;
        ndisCaptureSession = nullptr;
    }
}

void TestServiceIpBlacklist() {
    BlacklistFileGuard file(true);
    file.Write("198.51.100.0/24\n2001:db8::/64\n");
    Check(IpBlacklist::SetEnabled(false) && Settings::SetBool(Settings::Key::kIpBlacklistEnabled, true),
          "cannot simulate an IP blacklist setting saved by another process");
    const FirewallPolicy savedPolicy = FirewallPolicySetting::Load();
    Check(FirewallPolicySetting::Save(FirewallPolicy::AllowAll), "cannot save service IP test policy");
    RuleStore rules;
    auto host = IngestTestAccess::Create();
    host->Attach(&rules, nullptr, IngestMode::Service, FirewallPolicy::AllowAll);
    Check(IpBlacklist::Enabled() && IpBlacklist::IsBlocked(Ip(L"198.51.100.20")) &&
          IpBlacklist::IsBlocked(Ip(L"2001:db8::20")),
          "standalone service did not load the enabled IP blacklist without GUI");
    Ingest& guest = Ingest::ForSource(TrafficSource::Ndis);
    IngestTestAccess::ResetSessionState(guest);
    DriverVerdictSession hostSession, guestSession;
    captureSession = &hostSession;
    ndisCaptureSession = &guestSession;
    sentVerdicts.clear();
    ndisVerdicts.clear();
    host->BeginDriverSession(hostSession.Begin());
    guest.BeginDriverSession(guestSession.Begin());
    auto hostEvent = IngestOptimization::Event<pmkext::ConnectionFixedV4>(12345, 17);
    auto guestEvent = NdisEvent();
    guestEvent.remote_port = 12345;
    uint64_t id = 0;
    const auto receive = [&](bool blocked) {
        hostEvent.external_connection_id = guestEvent.id = ++id;
        host->HandleV4(hostEvent, nullptr, 0);
        guest.HandleNdis(guestEvent, nullptr, 0);
        Check(sentVerdicts.size() == id && ndisVerdicts.size() == id &&
              sentVerdicts.back().second == (blocked ? pmkext::Verdict::Block : pmkext::Verdict::PermanentAccept) &&
              ndisVerdicts.back().second == (blocked ? firewallxndisfilter::Client::Verdict::Block
                                                   : firewallxndisfilter::Client::Verdict::PermanentAccept),
              "standalone service returned a wrong IP blacklist verdict for a driver");
    };
    receive(true);
    Check(Settings::SetBool(Settings::Key::kIpBlacklistEnabled, false) &&
          host->ReloadServiceRules(L":memory:") && !IpBlacklist::Enabled(),
          "service retained the IP blacklist flag after GUI disconnect");
    receive(false);
    file.Write("203.0.113.0/24\n2001:db9::/64\n");
    Check(Settings::SetBool(Settings::Key::kIpBlacklistEnabled, true) &&
          host->ReloadServiceRules(L":memory:") && IpBlacklist::Enabled(),
          "service did not reload the IP blacklist after GUI disconnect");
    receive(false);
    const auto remote = Ip(L"203.0.113.20");
    std::copy_n(remote.b, sizeof(hostEvent.remote_ip), hostEvent.remote_ip);
    std::copy_n(remote.b, sizeof(guestEvent.remote_ip), guestEvent.remote_ip);
    receive(true);
    Check(std::filesystem::remove(file.path) && host->ReloadServiceRules(L":memory:"),
          "missing IP blacklist prevented service handoff");
    receive(false);
    host->EndDriverSession(hostSession.End());
    guest.EndDriverSession(guestSession.End());
    captureSession = nullptr;
    ndisCaptureSession = nullptr;
    Check(FirewallPolicySetting::Save(savedPolicy), "cannot restore policy after service IP tests");
}

void TestIpBlacklist() {
    TestIpBlacklistFiles();
    BlacklistFileGuard file(true);
    file.Write("198.51.100.0/25\n198.51.100.128/25\n2001:db8::/64\n");
    Check(IpBlacklist::Reload() == ERROR_SUCCESS, "cannot load IP blacklist event fixture");
    for (IngestMode mode : {IngestMode::Desktop, IngestMode::Service})
    for (FirewallPolicy policy : {FirewallPolicy::BlockAll, FirewallPolicy::Block,
            FirewallPolicy::Learning, FirewallPolicy::Allow, FirewallPolicy::AllowAll}) {
        TestIpBlacklistDriver<pmkext::ConnectionFixedV4>(mode, policy);
        TestIpBlacklistDriver<pmkext::ConnectionFixedV6>(mode, policy);
        TestIpBlacklistDriver<firewallxndisfilter::Client::ConnectionV4>(mode, policy);
        TestIpBlacklistDriver<firewallxndisfilter::Client::ConnectionV6>(mode, policy);
    }
    TestIpBlacklistPending();
    TestServiceIpBlacklist();
    FlowStore::Instance().Enable(true);
    FlowStore::Instance().Reset();
}

void TestBlacklistUpdateAccess() {
    using Event = pipe_transport::UniqueHandle;
    const std::wstring name = L"Global\\FirewallX.BlacklistUpdateTests." +
        std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());
    Event event{BlacklistUpdate::CreateUpdateEvent(name.c_str())};
    Check(event.IsValid() && WaitForSingleObject(event.Get(), 0) == WAIT_TIMEOUT,
          "blacklist update event must start nonsignalled");
    Check(SetEvent(event.Get()) != FALSE, "cannot signal blacklist update event");
    Event reopened{BlacklistUpdate::CreateUpdateEvent(name.c_str())};
    Check(reopened.IsValid() && WaitForSingleObject(reopened.Get(), 0) == WAIT_OBJECT_0 &&
          WaitForSingleObject(event.Get(), 0) == WAIT_TIMEOUT,
          "reopening reset the update signal or event was not auto-reset");

    // Ограниченный токен проверяет права BU даже при запуске теста администратором.
    Event processToken, restricted;
    HANDLE token = nullptr;
    Check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY |
              TOKEN_IMPERSONATE | TOKEN_ADJUST_DEFAULT, &token) != FALSE,
          "cannot open token for blacklist event access test");
    processToken.Reset(token);
    BYTE users[SECURITY_MAX_SID_SIZE]{};
    DWORD sidSize = sizeof(users);
    Check(CreateWellKnownSid(WinBuiltinUsersSid, nullptr, users, &sidSize) != FALSE,
          "cannot create Users SID");
    SID_AND_ATTRIBUTES restrictSid{users, 0};
    token = nullptr;
    Check(CreateRestrictedToken(processToken.Get(), DISABLE_MAX_PRIVILEGE, 0, nullptr,
              0, nullptr, 1, &restrictSid, &token) != FALSE,
          "cannot create restricted blacklist updater token");
    restricted.Reset(token);
    BYTE medium[SECURITY_MAX_SID_SIZE]{};
    sidSize = sizeof(medium);
    Check(CreateWellKnownSid(WinMediumLabelSid, nullptr, medium, &sidSize) != FALSE,
          "cannot create medium integrity SID");
    TOKEN_MANDATORY_LABEL label{{medium, SE_GROUP_INTEGRITY}};
    Check(SetTokenInformation(restricted.Get(), TokenIntegrityLevel, &label,
              static_cast<DWORD>(sizeof(label)) + sidSize) != FALSE &&
          ImpersonateLoggedOnUser(restricted.Get()) != FALSE,
          "cannot impersonate medium integrity blacklist updater");
    Event signal{OpenEventW(EVENT_MODIFY_STATE, FALSE, name.c_str())};
    const bool signalled = signal.IsValid() && SetEvent(signal.Get());
    Event steal{OpenEventW(SYNCHRONIZE, FALSE, name.c_str())};
    const DWORD stealError = steal.IsValid() ? ERROR_SUCCESS : GetLastError();
    const bool reverted = RevertToSelf() != FALSE;
    Check(reverted && signalled && !steal.IsValid() && stealError == ERROR_ACCESS_DENIED &&
          WaitForSingleObject(event.Get(), 0) == WAIT_OBJECT_0 &&
          WaitForSingleObject(event.Get(), 0) == WAIT_TIMEOUT,
          "standard updater cannot signal event or can consume its notifications");
}

void TestBlacklistUpdateReload() {
    BlacklistFileGuard domains, addresses(true);
    const size_t hostClears = driverCacheClears, ndisClears = ndisDriverCacheClears;
    for (unsigned enabled = 0; enabled < 4; ++enabled) {
        domains.Write("old.example\n");
        addresses.Write("203.0.113.20\n");
        Check(DomainBlacklist::SetEnabled(true) && IpBlacklist::SetEnabled(true) &&
              BlacklistUpdate::ReloadEnabled(), "cannot load initial update fixtures");
        Check(DomainBlacklist::SetEnabled((enabled & 1) != 0) &&
              IpBlacklist::SetEnabled((enabled & 2) != 0), "cannot configure enabled lists");
        domains.Write("new.example\n");
        addresses.Write("198.51.100.20\n");
        Check(BlacklistUpdate::ReloadEnabled() == (enabled != 0),
              "update did not reload exactly the enabled lists");
        Check(DomainBlacklist::SetEnabled(true) && IpBlacklist::SetEnabled(true) &&
              DomainBlacklist::IsBlocked(L"new.example") == ((enabled & 1) != 0) &&
              DomainBlacklist::IsBlocked(L"old.example") == ((enabled & 1) == 0) &&
              IpBlacklist::IsBlocked(Ip(L"198.51.100.20")) == ((enabled & 2) != 0) &&
              IpBlacklist::IsBlocked(Ip(L"203.0.113.20")) == ((enabled & 2) == 0),
              "notification updated a disabled list or retained an enabled list");
    }
    domains.Write("https://invalid.example\n");
    addresses.Write("192.0.2.20\n");
    Check(BlacklistUpdate::ReloadEnabled() && DomainBlacklist::IsBlocked(L"new.example") &&
          IpBlacklist::IsBlocked(Ip(L"192.0.2.20")),
          "invalid domain file prevented independent IP update or replaced the index");
    const HANDLE locked = CreateFileW(addresses.path.c_str(), GENERIC_READ, 0, nullptr,
                                     OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(locked != INVALID_HANDLE_VALUE, "cannot lock IP update fixture");
    const bool failed = !BlacklistUpdate::ReloadEnabled();
    CloseHandle(locked);
    Check(failed && DomainBlacklist::IsBlocked(L"new.example") &&
          IpBlacklist::IsBlocked(Ip(L"192.0.2.20")), "failed update discarded active lists");
    Check(std::filesystem::remove(domains.path) && std::filesystem::remove(addresses.path) &&
          BlacklistUpdate::ReloadEnabled() && !DomainBlacklist::IsBlocked(L"new.example") &&
          !IpBlacklist::IsBlocked(Ip(L"192.0.2.20")), "missing update files were not empty lists");
    Check(driverCacheClears == hostClears && ndisDriverCacheClears == ndisClears,
          "blacklist notification unexpectedly cleared driver caches");
}

struct BlacklistServiceUpdateProbe {
    static inline const BlacklistFileGuard* domains = nullptr;
    static inline const BlacklistFileGuard* addresses = nullptr;
    static inline HANDLE update = nullptr;
    static inline unsigned step = 0;
    static DWORD Wait(DWORD count, const HANDLE* events, DWORD, bool&, bool& connected) {
        switch (step++) {
        case 0:
            Check(count == 4 && events[3] == update, "local service is not waiting for updates");
            domains->Write("updated.example\n");
            addresses->Write("198.51.100.20\n");
            SetEvent(update);
            return WaitForMultipleObjects(count, events, FALSE, 0);
        case 1:
            Check(DomainBlacklist::IsBlocked(L"updated.example") &&
                  IpBlacklist::IsBlocked(Ip(L"198.51.100.20")), "service did not apply update event");
            // Подключение произошло после формирования старого набора ожидания.
            connected = true;
            domains->Write("proxy.example\n");
            addresses->Write("192.0.2.20\n");
            SetEvent(update);
            return WaitForMultipleObjects(count, events, FALSE, 0);
        case 2:
            Check(count == 3 && DomainBlacklist::IsBlocked(L"updated.example") &&
                  !DomainBlacklist::IsBlocked(L"proxy.example") &&
                  IpBlacklist::IsBlocked(Ip(L"198.51.100.20")) &&
                  WaitForSingleObject(update, 0) == WAIT_OBJECT_0,
                  "proxy consumed the late signal instead of returning it to desktop");
            return WAIT_TIMEOUT;
        case 3:
            Check(count == 3, "connected service resumed update tracking");
            // Во время proxy уведомление остаётся выставленным до смены маршрута.
            SetEvent(update);
            connected = false;
            SetEvent(events[2]);
            return WaitForMultipleObjects(count, events, FALSE, 0);
        case 4:
            Check(count == 4, "disconnected service did not resume update tracking");
            return WaitForMultipleObjects(count, events, FALSE, 0);
        default:
            Check(DomainBlacklist::IsBlocked(L"proxy.example") &&
                  !DomainBlacklist::IsBlocked(L"updated.example") &&
                  IpBlacklist::IsBlocked(Ip(L"192.0.2.20")) &&
                  WaitForSingleObject(update, 0) == WAIT_TIMEOUT,
                  "service lost pending notification on desktop disconnect");
            return WAIT_OBJECT_0;
        }
    }
};

void TestBlacklistUpdateService() {
    BlacklistFileGuard domains, addresses(true);
    domains.Write("old.example\n");
    addresses.Write("203.0.113.20\n");
    Check(DomainBlacklist::SetEnabled(true) && IpBlacklist::SetEnabled(true) &&
          BlacklistUpdate::ReloadEnabled(), "cannot prepare service update fixtures");
    pipe_transport::UniqueHandle update{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    Check(update.IsValid(), "cannot create isolated service update event");
    Ingest::Instance().Attach(nullptr, nullptr, IngestMode::Service);
    struct Restore {
        ~Restore() {
            IngestWorkProbe::serviceLoopWait = nullptr;
            Ingest::Instance().Detach();
        }
    } restore;
    BlacklistServiceUpdateProbe::domains = &domains;
    BlacklistServiceUpdateProbe::addresses = &addresses;
    BlacklistServiceUpdateProbe::update = update.Get();
    BlacklistServiceUpdateProbe::step = 0;
    IngestWorkProbe::serviceLoopWait = BlacklistServiceUpdateProbe::Wait;
    IngestWorkProbe::ServiceMaintenance(true, update.Get());
    Check(BlacklistServiceUpdateProbe::step == 6, "service update scenarios were skipped");
}

} // безымянное пространство имён
