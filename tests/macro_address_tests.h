#pragma once
#include "RuleDb.h"
#include <array>

namespace {
IpAddr MacroIp(const wchar_t* text) {
    IpAddr ip;
    Check(ParseIpAddr(text, ip), "invalid macro test address");
    return ip;
}

void TestMacroConstantsBuiltOnce() {
    ResetFixture();
    auto source = SampleAdapters();
    SetAdapters(source);
    auto version = AddrMacros::Version(true);
    const auto parses = macroAddressParses.load();
    Check(parses != 0, "constant address ranges were not initialized");
    const auto local = AddrMacros::Resolve(AddrMacro::LocalAddresses);
    const auto global = AddrMacros::Resolve(AddrMacro::GlobalAddresses);
    const auto unchanged = [](AddrMacro macro, const std::vector<MacroEntry>& expected) {
        const auto actual = AddrMacros::Resolve(macro);
        return actual.size() == expected.size() &&
            std::equal(actual.begin(), actual.end(), expected.begin(),
                       [](const MacroEntry& a, const MacroEntry& b) {
                           return a.addr == b.addr && a.prefix == b.prefix;
                       });
    };
    for (BYTE i = 1; i <= 3; ++i) {
        source.front().dns_servers = {Ip4(8, 8, 4, i)};
        SetAdapters(source);
        const auto normalizations = macroPrefixNormalizations.load();
        const auto next = AddrMacros::Version(true);
        // Четыре вызова для подсетей/broadcast интерфейсов и один для нового DNS.
        // Постоянные и остальные сетевые индексы должны использоваться повторно.
        Check(macroPrefixNormalizations == normalizations + 5,
              "DNS update rebuilt an unchanged macro index");
        Check(next > version && AddrMacros::Matches(AddrMacro::DnsServers, Ip4(8, 8, 4, i)),
              "constant caching prevented dynamic macro updates");
        version = next;
        Check(macroAddressParses == parses &&
                  unchanged(AddrMacro::LocalAddresses, local) &&
                  unchanged(AddrMacro::GlobalAddresses, global),
              "network refresh rebuilt or changed constant address ranges");
        // Повторный запуск watcher тоже не должен заново вычислять константы.
        AddrMacros::Shutdown();
    }
}

void TestMacroRuleCacheVersion() {
    for (bool notifications : {true, false}) {
        ResetFixture();
        auto source = SampleAdapters();
        SetAdapters(source);
        if (!notifications) {
            std::lock_guard lock(fixtureMutex);
            notificationError = ERROR_ACCESS_DENIED;
        }
        auto& watcher = net::SharedNetworkInterfaces();
        {
            RuleStore store;
            Rule rule;
            rule.scope = RuleScope::Global;
            rule.conds = CondRemoteAddr;
            AddrItem address;
            address.macro = AddrMacro::DnsServers;
            rule.remoteAddrs = {address};
            rule.action = RuleAction::Block;
            store.Add(rule);
            Rule fallback = rule;
            fallback.id = 0;
            fallback.conds = CondNone;
            fallback.action = RuleAction::Allow;
            store.Add(fallback);
            Check(store.macroConds() && !store.serviceConds() &&
                  store.canCacheMatches() == notifications,
                  "macro cache ignored notification health or service conditions");
            MatchQuery query;
            query.remoteAddr = Ip4(1, 1, 1, 1);
            RuleAction action = RuleAction::Allow;
            uint64_t matchedVersion = 0;
            Check(store.MatchVerdict(query, action, matchedVersion) && action == RuleAction::Block,
                  "macro cache fixture did not match its initial resolver");
            auto version = store.version();
            const auto reads = enumerationCalls.load();
            for (size_t i = 0; i < 1000; ++i)
                Check(store.version() == version, "stable macros invalidated the rule cache");
            Check(enumerationCalls == reads, "stable macro cache checks enumerated adapters");
            source.front().dns_servers = {Ip4(8, 8, 4, 4)};
            SetAdapters(source);
            if (notifications) {
                // Обновление опубликовано, но callback RuleStore не нужен:
                // version обязан заметить новое поколение синхронно.
                Check(watcher.Refresh(), "cannot refresh the macro cache fixture");
            } else {
                macroTick += AddrMacros::kCacheTtlMs;
                const auto before = enumerationCalls.load();
                Check(store.version() == version && enumerationCalls == before,
                      "macro version check performed fallback enumeration");
                Check(store.MatchVerdict(query, action) && action == RuleAction::Allow,
                      "direct macro matching did not recover the DNS snapshot");
            }
            Check(store.version() != version,
                  "DNS change did not invalidate cached rule decisions");
            version = store.version();
            Check(store.MatchVerdict(query, action, matchedVersion) && action == RuleAction::Allow &&
                  matchedVersion == version,
                  "old resolver retained a cached matching macro rule");
            query.remoteAddr = Ip4(8, 8, 4, 4);
            Check(store.MatchVerdict(query, action, matchedVersion) && action == RuleAction::Block,
                  "new resolver did not match after cache invalidation");
            Check(watcher.Refresh() && store.version() == version,
                  "identical macro values invalidated the rule cache");
            // Локальное макроусловие использует то же поколение, не только DNS.
            rule.conds = CondLocalAddr;
            address.macro = AddrMacro::AllMyAddresses;
            rule.localAddrs = {address};
            Check(store.Update(rule), "cannot update the local macro cache fixture");
            query.localAddr = Ip4(10, 23, 4, 5);
            Check(store.MatchVerdict(query, action) && action == RuleAction::Block,
                  "local macro fixture did not match its own address");
            version = store.version();
            source.front().unicast.front().address = Ip4(10, 23, 4, 6);
            SetAdapters(source);
            if (notifications) Check(watcher.Refresh(), "cannot refresh local macro values");
            else {
                macroTick += AddrMacros::kCacheTtlMs;
                Check(store.MatchVerdict(query, action) && action == RuleAction::Allow,
                      "direct macro matching did not recover its local address");
            }
            Check(store.version() != version && store.MatchVerdict(query, action) &&
                  action == RuleAction::Allow,
                  "local address change retained an obsolete macro result");
        }
        AddrMacros::Shutdown();
    }
}

void TestMacroShutdownDuringCallback() {
    ResetFixture();
    auto source = SampleAdapters();
    SetAdapters(source);
    auto& watcher = net::SharedNetworkInterfaces();
    HANDLE entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE stopped = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Check(entered && release && stopped, "cannot create shutdown test events");
    std::atomic<bool> restarted{false};
    const auto gate = watcher.Subscribe([&](const auto&) {
        SetEvent(entered);
        WaitForSingleObject(release, INFINITE);
        // Даже обычное разрешение макроса из callback не должно перезапустить
        // watcher или ждать его lifecycle mutex во время Shutdown.
        AddrMacros::Version();
        restarted = watcher.IsRunning();
    });
    {
        RuleStore store;
        Rule rule;
        rule.scope = RuleScope::Global;
        rule.conds = CondRemoteAddr;
        AddrItem address;
        address.macro = AddrMacro::DnsServers;
        rule.remoteAddrs = {address};
        store.Add(rule);
        AddrMacros::Version();
        source.front().dns_servers = {Ip4(8, 8, 4, 4)};
        SetAdapters(source);
        NotifyAddress();
        Check(WaitForSingleObject(entered, 3000) == WAIT_OBJECT_0,
              "watcher did not enter the shutdown callback");
        std::thread shutdown([&] {
            AddrMacros::Shutdown();
            SetEvent(stopped);
        });
        WaitUntil([&] { return !watcher.IsRunning(); });
        const auto reads = enumerationCalls.load();
        SetEvent(release);
        if (WaitForSingleObject(stopped, 3000) != WAIT_OBJECT_0) {
            std::cerr << "macro shutdown deadlocked with its watcher callback\n";
            std::_Exit(1);
        }
        shutdown.join();
        Check(!restarted && enumerationCalls == reads && registrations == 0,
              "shutdown callback restarted the watcher or enumerated adapters");
    }
    watcher.Unsubscribe(gate);
    CloseHandle(entered);
    CloseHandle(release);
    CloseHandle(stopped);
    Check(watcher.Start(), "watcher cannot restart after macro shutdown");
    AddrMacros::Shutdown();
}

void TestMacroFallbackDoesNotDelayUnconditionalVerdict() {
    for (unsigned failure = 0; failure < 3; ++failure) {
        ResetFixture();
        SetAdapters(SampleAdapters());
        if (failure == 0) {
            std::lock_guard lock(fixtureMutex);
            notificationError = ERROR_ACCESS_DENIED;
        }
        auto& watcher = net::SharedNetworkInterfaces();
        {
            RuleStore store;
            Rule fast;
            fast.scope = RuleScope::Global;
            fast.conds = CondNone;
            fast.action = RuleAction::Allow;
            store.Add(fast);
            Rule macro;
            macro.scope = RuleScope::Global;
            macro.conds = CondRemoteAddr;
            AddrItem address;
            address.macro = AddrMacro::DnsServers;
            macro.remoteAddrs = {address};
            macro.action = RuleAction::Block;
            store.Add(macro);
            AddrMacros::Version();
            if (failure == 1) watcher.Stop();
            if (failure == 2) {
                {
                    std::lock_guard lock(fixtureMutex);
                    enumerationError = ERROR_GEN_FAILURE;
                }
                Check(!watcher.Refresh(), "cannot fail watcher enumeration");
                std::lock_guard lock(fixtureMutex);
                enumerationError = ERROR_SUCCESS;
            }
            macroTick += AddrMacros::kCacheTtlMs;
            const auto reads = enumerationCalls.load();
            const auto version = store.version();
            Check(!store.canCacheMatches(), "unhealthy macro snapshot remained cacheable");
            MatchQuery query;
            query.remoteAddr = Ip4(8, 8, 4, 4);
            RuleAction action = RuleAction::Drop;
            for (unsigned i = 0; i < 100; ++i) {
                Check(store.version() == version && store.MatchVerdict(query, action) &&
                      action == RuleAction::Allow,
                      "unconditional verdict changed during macro fallback");
            }
            Check(enumerationCalls == reads,
                  "unconditional verdict or version check enumerated adapters");
            auto source = SampleAdapters();
            source.front().dns_servers = {query.remoteAddr};
            SetAdapters(source);
            Check(store.Remove(fast.id), "cannot remove the unconditional rule");
            Check(store.MatchVerdict(query, action) && action == RuleAction::Block &&
                  enumerationCalls > reads,
                  "reaching a macro rule no longer recovers its fallback snapshot");
        }
        AddrMacros::Shutdown();
    }
}

void TestMacroPrefixIndex() {
    const std::vector<MacroEntry> examples{
        {MacroIp(L"10.12.34.56"), 16}, {MacroIp(L"10.12.34.200"), -1},
        {MacroIp(L"10.0.0.7"), 24}, {MacroIp(L"10.90.80.70"), 8},
        {MacroIp(L"192.0.2.200"), 25}, {MacroIp(L"192.0.3.7"), 1000},
        {MacroIp(L"192.0.3.8"), -9}, {MacroIp(L"0.0.0.0"), 32},
        {MacroIp(L"255.255.255.255"), -1},
        {MacroIp(L"2001:db8:8000::80"), 64},
        {MacroIp(L"2001:db8:ffff:1234::55"), 33},
        {MacroIp(L"2001:db8:8000::81"), -1},
        {MacroIp(L"2001:db8:7fff:ffff::ffff"), 65},
        {MacroIp(L"2001:db9::7"), 127},
        {MacroIp(L"::1"), -1},
        {MacroIp(L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 1000},
    };
    const auto verify = [](const std::vector<MacroEntry>& values) {
        MacroSet set;
        for (const auto& value : values) Add(set, value.addr, value.prefix);
        const auto original = set.values;
        set.BuildIndex();
        Check(set.values.size() == original.size() &&
                  std::equal(set.values.begin(), set.values.end(), original.begin(),
                      [](const MacroEntry& a, const MacroEntry& b) {
                          return a.addr == b.addr && a.prefix == b.prefix;
                      }), "building a lookup index modified displayed macro values");
        for (size_t i = 1; i < set.index.size(); ++i)
            Check(set.index[i - 1].addr.Cmp(set.index[i].addr) < 0 &&
                      !IpMatchesPrefix(set.index[i].addr, set.index[i - 1].addr, set.index[i - 1].prefix),
                  "prefix index is unsorted or contains nested networks");
        const auto normalizations = macroPrefixNormalizations.load();
        set.BuildIndex();
        Check(macroPrefixNormalizations == normalizations, "a prepared index was rebuilt");
        const auto probe = [&](const IpAddr& ip) {
            const bool expected = std::any_of(original.begin(), original.end(), [&](const MacroEntry& e) {
                return IpMatchesPrefix(ip, e.addr, e.prefix);
            });
            const auto checks = macroPrefixChecks.load();
            Check(set.Matches(ip) == expected, "indexed prefix lookup disagrees with linear reference");
            Check(macroPrefixChecks <= checks + 1 && macroPrefixNormalizations == normalizations,
                  "indexed lookup scanned prefixes or rebuilt an index");
        };
        const auto neighbors = [&](const IpAddr& ip) {
            probe(ip);
            for (bool increment : {false, true}) {
                IpAddr neighbor = ip;
                for (int i = static_cast<int>(ip.len()) - 1; i >= 0; --i) {
                    if (increment ? ++neighbor.b[i] != 0 : neighbor.b[i]-- != 0) {
                        probe(neighbor);
                        break;
                    }
                }
            }
        };
        for (const auto& entry : original) {
            IpAddr first = entry.addr, last = entry.addr;
            if (entry.prefix >= 0) {
                ApplyPrefix(first, entry.prefix, false);
                ApplyPrefix(last, entry.prefix, true);
            }
            neighbors(first);
            neighbors(last);
        }
        uint32_t random = 0x17b2a43du;
        for (int i = 0; i < 4096; ++i) {
            IpAddr ip;
            ip.family = i % 2 ? AF_INET : AF_INET6;
            for (size_t byte = 0; byte < ip.len(); ++byte) {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                ip.b[byte] = static_cast<uint8_t>(random);
            }
            probe(ip);
        }
        IpAddr invalid;
        invalid.family = AF_UNSPEC;
        probe(invalid);
    };
    verify(examples);
    auto reversed = examples;
    std::reverse(reversed.begin(), reversed.end());
    verify(reversed);
    verify({});
    // /0 отдельно: полное покрытие не должно скрыть ошибки в остальных примерах.
    verify({{MacroIp(L"1.2.3.4"), 0}, {MacroIp(L"2001:db8::1"), 0},
            {MacroIp(L"10.0.0.1"), -1}, {MacroIp(L"::1"), -1}});
}

void TestMacroLargeIndex() {
    MacroSet set;
    constexpr unsigned count = 4096;
    const IpAddr base6 = MacroIp(L"2001:db8::2");
    for (unsigned i = count; i-- > 0;) {
        set.values.push_back({Ip4(10, static_cast<BYTE>(i >> 8), static_cast<BYTE>(i), 2), -1});
        IpAddr ip6 = base6;
        ip6.b[12] = static_cast<BYTE>(i >> 8);
        ip6.b[13] = static_cast<BYTE>(i);
        set.values.push_back({ip6, -1});
    }
    set.indexDirty = true;
    set.BuildIndex();
    Check(set.index.size() == count * 2, "large address index lost distinct hosts");
    const auto checks = macroPrefixChecks.load();
    const auto normalizations = macroPrefixNormalizations.load();
    for (const auto& entry : set.values) {
        Check(set.Matches(entry.addr), "large index lost an exact host");
        IpAddr hole = entry.addr;
        ++hole.b[hole.len() - 1];
        Check(!set.Matches(hole), "large index matched a gap between hosts");
    }
    Check(macroPrefixChecks <= checks + count * 4 && macroPrefixNormalizations == normalizations,
          "large index lookup scanned entries or rebuilt ranges");
}

void TestMacroAddressFamilies() {
    ResetFixture();
    SetAdapters(SampleAdapters());
    AddrMacros::Version(true);
    size_t count = 0;
    const auto* defs = AddrMacros::All(count);
    Check(count == 30, "missing address macros or address-family variants");
    std::array<bool, static_cast<size_t>(AddrMacro::Count)> seen{};
    const IpAddr probes[] = {
        Ip4(1, 1, 1, 1), Ip4(10, 23, 4, 5), Ip4(10, 23, 4, 199),
        Ip4(10, 23, 4, 255), Ip4(127, 2, 3, 4), Ip4(239, 1, 2, 3),
        MacroIp(L"::1"), Ip6(1), Ip6(5), Ip6(21), Ip6(200),
        MacroIp(L"fc00::1"), MacroIp(L"ff02::1"), MacroIp(L"2606:4700:4700::1111"),
    };
    for (size_t i = 0; i < count; ++i) {
        const auto& def = defs[i];
        Check(!seen[static_cast<size_t>(def.id)], "duplicate macro identifier");
        seen[static_cast<size_t>(def.id)] = true;
        Check(AddrMacros::Parse(def.name) == def.id &&
                  AddrMacros::Parse(std::wstring(L"@") + def.name) == def.id &&
                  std::wstring(AddrMacros::Name(def.id)) == def.name,
              "macro name/token does not roundtrip");
        std::wstring lower = def.name;
        for (auto& c : lower) c = static_cast<wchar_t>(towlower(c));
        Check(AddrMacros::Parse(lower) == def.id, "macro token parsing became case-sensitive");
        const auto values = AddrMacros::Resolve(def.id);
        for (const auto& value : values)
            Check(AddrMacros::Matches(def.id, value.addr), "resolved prefix disagrees with matcher");
        if (def.source == AddrMacro::None) continue;
        const auto base = AddrMacros::Resolve(def.source);
        size_t expected = 0;
        for (const auto& value : base) {
            if (value.addr.family != def.family) continue;
            ++expected;
            Check(std::any_of(values.begin(), values.end(), [&](const MacroEntry& other) {
                return other.addr == value.addr && other.prefix == value.prefix;
            }), "family variant lost a prefix or changed its length");
        }
        Check(values.size() == expected, "family variant contains another address family");
        for (const auto& probe : probes)
            Check(AddrMacros::Matches(def.id, probe) ==
                      (probe.family == def.family && AddrMacros::Matches(def.source, probe)),
                  "family variant does not filter the original macro");
    }
    Check(AddrMacros::Resolve(AddrMacro::WinsServersIpv6).empty() &&
              AddrMacros::Resolve(AddrMacro::BroadcastAddressesIpv6).empty(),
          "an empty IPv6 set acquired fabricated IPv4 addresses");
    Check(AddrMacros::Parse(L"@UNKNOWN_IPV4") == AddrMacro::None &&
              AddrMacros::Resolve(AddrMacro::Count).empty() &&
              !AddrMacros::Matches(static_cast<AddrMacro>(255), probes[0]),
          "unknown macros were not rejected");

    // Обновление базового снимка одновременно обновляет оба варианта семейства.
    auto source = SampleAdapters();
    source.front().dns_servers = {Ip4(8, 8, 8, 8), MacroIp(L"2606:4700:4700::1111")};
    SetAdapters(source);
    AddrMacros::Version(true);
    Check(AddrMacros::Matches(AddrMacro::DnsServersIpv4, Ip4(8, 8, 8, 8)) &&
              !AddrMacros::Matches(AddrMacro::DnsServersIpv4, Ip4(1, 1, 1, 1)) &&
              AddrMacros::Matches(AddrMacro::DnsServersIpv6, source.front().dns_servers.back()) &&
              !AddrMacros::Matches(AddrMacro::DnsServersIpv6, Ip6(53)),
          "address family variants retained a stale network snapshot");
    AddrMacros::Shutdown();
}

void TestMacroAddressRanges() {
    ResetFixture();
    SetAdapters({});
    AddrMacros::Version(true);
    struct Example { const wchar_t* text; bool local; bool global; };
    const Example examples[] = {
        {L"0.0.0.0", false, false}, {L"0.255.255.255", false, false},
        {L"1.0.0.0", false, true}, {L"8.8.8.8", false, true},
        {L"9.255.255.255", false, true}, {L"10.0.0.0", true, false},
        {L"10.255.255.255", true, false}, {L"11.0.0.0", false, true},
        {L"100.63.255.255", false, true}, {L"100.64.0.0", true, false},
        {L"100.127.255.255", true, false}, {L"100.128.0.0", false, true},
        {L"126.255.255.255", false, true}, {L"127.0.0.0", true, false},
        {L"127.255.255.255", true, false}, {L"128.0.0.0", false, true},
        {L"169.253.255.255", false, true}, {L"169.254.0.0", true, false},
        {L"169.254.255.255", true, false}, {L"169.255.0.0", false, true},
        {L"172.15.255.255", false, true}, {L"172.16.0.0", true, false},
        {L"172.31.255.255", true, false}, {L"172.32.0.0", false, true},
        {L"192.0.0.8", false, false}, {L"192.0.0.9", false, true},
        {L"192.0.0.10", false, true}, {L"192.0.0.11", false, false},
        {L"192.0.0.170", false, false}, {L"192.0.0.255", false, false},
        {L"192.0.1.0", false, true}, {L"192.0.2.1", false, false},
        {L"192.31.196.1", false, true}, {L"192.52.193.1", false, true},
        {L"192.88.99.1", false, false}, {L"192.88.99.2", false, false},
        {L"192.167.255.255", false, true}, {L"192.168.0.0", true, false},
        {L"192.168.255.255", true, false}, {L"192.169.0.0", false, true},
        {L"192.175.48.1", false, true}, {L"198.17.255.255", false, true},
        {L"198.18.0.0", false, false}, {L"198.19.255.255", false, false},
        {L"198.20.0.0", false, true}, {L"198.51.100.1", false, false},
        {L"203.0.113.1", false, false}, {L"223.255.255.255", false, true},
        {L"224.0.0.0", false, false}, {L"239.255.255.255", false, false},
        {L"240.0.0.0", false, false}, {L"255.255.255.255", false, false},
        {L"::", false, false}, {L"::1", true, false}, {L"::2", false, false},
        {L"::ffff:8.8.8.8", false, false}, {L"64:ff9b::808:808", false, true},
        {L"64:ff9b:1::1", false, false}, {L"100::1", false, false},
        {L"100:0:0:1::1", false, false}, {L"2001::1", false, false},
        {L"2001:1::", false, false}, {L"2001:1::1", false, true},
        {L"2001:1::2", false, true}, {L"2001:1::3", false, true},
        {L"2001:1::4", false, false}, {L"2001:2::1", false, false},
        {L"2001:3::1", false, true}, {L"2001:4:112::1", false, true},
        {L"2001:4:113::1", false, false}, {L"2001:10::1", false, false},
        {L"2001:20::1", false, false}, {L"2001:30::1", false, false},
        {L"2001:200::1", false, true}, {L"2001:db8::1", false, false},
        {L"2001:db9::1", false, true}, {L"2001:4860:4860::8888", false, true},
        {L"2002::1", false, false}, {L"2003::1", false, true},
        {L"2620:4f:8000::1", false, true}, {L"3fff::", false, false},
        {L"3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false, false},
        {L"3fff:1000::1", false, true}, {L"4000::1", false, false},
        {L"5f00::1", false, false}, {L"fbff:ffff::1", false, false},
        {L"fc00::", true, false}, {L"fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, false},
        {L"fe00::1", false, false}, {L"fe7f:ffff::1", false, false},
        {L"fe80::", true, false}, {L"febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, false},
        {L"fec0::", true, false}, {L"feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, false},
        {L"ff00::", false, false}, {L"ff02::1", false, false},
        {L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, false},
    };
    for (const auto& example : examples) {
        const IpAddr ip = MacroIp(example.text);
        const AddrMacro localFamily = ip.family == AF_INET ? AddrMacro::LocalAddressesIpv4 : AddrMacro::LocalAddressesIpv6;
        const AddrMacro globalFamily = ip.family == AF_INET ? AddrMacro::GlobalAddressesIpv4 : AddrMacro::GlobalAddressesIpv6;
        if (AddrMacros::Matches(AddrMacro::LocalAddresses, ip) != example.local ||
            AddrMacros::Matches(AddrMacro::GlobalAddresses, ip) != example.global ||
            AddrMacros::Matches(localFamily, ip) != example.local ||
            AddrMacros::Matches(globalFamily, ip) != example.global) {
            std::wcerr << L"Wrong local/public address classification: " << example.text << L'\n';
            Check(false, "local/public address classification failed");
        }
        for (AddrMacro macro : {AddrMacro::LocalAddresses, AddrMacro::GlobalAddresses}) {
            const auto values = AddrMacros::Resolve(macro);
            const bool resolved = std::any_of(values.begin(), values.end(), [&](const MacroEntry& e) {
                return IpMatchesPrefix(ip, e.addr, e.prefix);
            });
            Check(resolved == AddrMacros::Matches(macro, ip), "displayed ranges disagree with matching");
        }
    }
    AddrMacros::Shutdown();
}

void TestMacroAddressPersistenceAndTranslations() {
    RuleDb database;
    std::wstring error;
    Check(database.Open(L":memory:", error), "cannot open macro test database");
    size_t count = 0;
    const auto* defs = AddrMacros::All(count);
    std::vector<Rule> original;
    for (size_t i = 0; i < count; ++i) {
        Rule rule;
        rule.id = i + 1;
        rule.scope = RuleScope::Global;
        rule.conds = CondLocalAddr | CondRemoteAddr;
        AddrItem address;
        address.macro = defs[i].id;
        rule.localAddrs = rule.remoteAddrs = {address};
        original.push_back(rule);
    }
    Check(database.SaveAll(original, error), "cannot save macro address rules");
    std::vector<Rule> loaded;
    uint64_t maxId = 0;
    Check(database.Load(loaded, maxId, error) && loaded.size() == original.size() && maxId == count,
          "macro rule persistence lost rules");
    for (size_t i = 0; i < count; ++i)
        Check(loaded[i].localAddrs == original[i].localAddrs &&
                  loaded[i].remoteAddrs == original[i].remoteAddrs &&
                  loaded[i].remoteAddrs.front().Token() == std::wstring(L"@") + defs[i].name,
              "macro address identifier changed during SQLite roundtrip");

    const UiLang previous = CurrentUiLang();
    size_t languageCount = 0;
    const auto* languages = UiLangs(languageCount);
    for (size_t i = 0; i < languageCount; ++i) {
        SetUiLang(languages[i].lang);
        for (UINT id : {IDS_MACRO_LOCAL_ADDRESSES, IDS_MACRO_GLOBAL_ADDRESSES,
                        IDS_MACRO_IPV4_ONLY_FMT, IDS_MACRO_IPV6_ONLY_FMT,
                        IDS_MACRO_LOCAL_NAME, IDS_MACRO_GLOBAL_NAME,
                        IDS_MACRO_NAME_IPV4_FMT, IDS_MACRO_NAME_IPV6_FMT}) {
            // Проверяем именно выбранный язык: fallback не должен скрывать пропуск.
            HRSRC resource = FindResourceExW(nullptr, RT_STRING, MAKEINTRESOURCEW(id / 16 + 1),
                                           languages[i].winLangId);
            Check(resource != nullptr, "macro resource block is missing for a language");
            const auto* value = static_cast<const WORD*>(LockResource(LoadResource(nullptr, resource)));
            Check(value != nullptr, "cannot read macro resource block");
            for (UINT slot = 0; slot < id % 16; ++slot) value += *value + 1;
            Check(*value != 0, "macro string is missing for a language");
        }
        for (size_t j = 0; j < count; ++j) {
            Check(AddrMacros::DisplayName(defs[j].id) == defs[j].name,
                  "macro identifier display differs from the stored token");
            const std::wstring description = AddrMacros::Description(defs[j].id);
            Check(!description.empty() && description.find(L"%s") == std::wstring::npos,
                  "macro description/translation is missing or contains an unexpanded format");
            if (defs[j].family != AF_UNSPEC)
                Check(description.find(defs[j].family == AF_INET ? L"IPv4" : L"IPv6") != std::wstring::npos,
                      "family macro description does not identify its address family");
        }
    }
    SetUiLang(previous);
}
} // namespace
