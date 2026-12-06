#pragma once
#include "geoip_fixture.h"

namespace {
AddrItem GeoAddress(std::wstring_view token) {
    AddrItem address;
    Check(AddrItem::ParseGeoToken(token, address), "cannot parse GeoIP address condition");
    return address;
}

GeoIpFixture::Bytes GeoRangeFixture(unsigned version) {
    const std::string_view records[] = {
        "AU, AS13335, Cloudflare, Inc.", "CA, AS15169, Google LLC",
        "AU, AS13335, Cloudflare, Inc.", "DE", "AS64512, Example, Inc.",
        "Organization only", "AS4294967295, Maximum ASN", ""
    };
    const size_t ipSize = version == 4 ? 4 : 16;
    const size_t stride = ipSize + 4;
    std::vector<uint8_t> strings{0};
    std::vector<uint32_t> offsets;
    std::unordered_map<std::string_view, uint32_t> known{{"", 0}};
    for (const auto text : records) {
        const auto [entry, added] = known.try_emplace(text, static_cast<uint32_t>(strings.size()));
        offsets.push_back(entry->second);
        if (added) {
            strings.insert(strings.end(), text.begin(), text.end());
            strings.push_back(0);
        }
    }
    GeoIpFixture::Bytes bytes(GeoIpFormat::HeaderSize + GeoIpFormat::IndexSize + 8 * stride);
    std::memcpy(bytes.data(), GeoIpFormat::Magic, sizeof(GeoIpFormat::Magic));
    GeoIpFormat::Write32(bytes.data() + 8, GeoIpFormat::Version);
    GeoIpFormat::Write32(bytes.data() + 12, version);
    GeoIpFormat::Write32(bytes.data() + 16, 8);
    GeoIpFormat::Write32(bytes.data() + 20, static_cast<uint32_t>(strings.size()));
    GeoIpFormat::Write32(bytes.data() + 24, GeoIpFormat::IndexCount);
    auto index = bytes.data() + GeoIpFormat::HeaderSize;
    for (uint32_t i = 0; i < GeoIpFormat::IndexCount; ++i)
        GeoIpFormat::Write32(index + static_cast<size_t>(i) * 4, std::min(i >> 13, 7u));
    auto entries = index + GeoIpFormat::IndexSize;
    for (size_t i = 0; i < offsets.size(); ++i) {
        entries[i * stride] = static_cast<uint8_t>(i * 32);
        GeoIpFormat::Write32(entries + i * stride + ipSize, offsets[i]);
    }
    bytes.insert(bytes.end(), strings.begin(), strings.end());
    return bytes;
}

void TestGeoIpCatalogs() {
    GeoIpFixture::FixtureDir dir;
    GeoIpFixture::WriteFile(dir.path / L"geoipv4.bin", GeoRangeFixture(4));
    GeoIpFixture::WriteFile(dir.path / L"geoipv6.bin", GeoRangeFixture(6));
    GeoIp db;
    Check(db.OpenDirectory(dir.path.wstring()), "cannot open catalog fixtures");
    // Каждый потребитель владеет своим результатом; чтение из разных потоков
    // не публикует общий каталог и не меняет уже полученные строки.
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < 8; ++i) threads.emplace_back([&] {
        for (uint16_t family : {uint16_t{AF_INET}, uint16_t{AF_INET6}}) {
            const auto countries = db.Countries(family);
            const auto systems = db.AutonomousSystems(family);
            Check(countries == std::vector<uint16_t>({0x4155, 0x4341, 0x4445}),
                  "country catalog is not sorted and deduplicated");
            Check(systems.size() == 4 && systems[0].value == 13335 &&
                  systems[0].text == L"AS13335 — Cloudflare, Inc." && systems[1].value == 15169 &&
                  systems[2].value == 64512 && systems[3].value == UINT32_MAX,
                  "ASN catalog lost numbers, organizations or deduplication");
            auto independent = db.AutonomousSystems(family);
            Check(independent.data() != systems.data() && independent.size() == systems.size(),
                  "ASN catalogs share storage instead of belonging to their consumers");
            independent[0].text.clear();
            Check(systems[0].text == L"AS13335 — Cloudflare, Inc.",
                  "changing a consumer catalog changed another consumer");
            for (unsigned n = 0; n < 32; ++n) {
                IpAddr address;
                address.family = family;
                address.b[0] = 70;
                const auto attributes = db.AttributesAt(address);
                Check(attributes.country == 0x4155 && attributes.asn == 13335,
                      "direct numeric attributes disagree with address lookup");
                address.b[0] = 150;
                Check(db.AttributesAt(address).country == 0 && db.AttributesAt(address).asn == 64512,
                      "ASN without a country cannot be matched");
                address.b[0] = 180;
                Check(db.AttributesAt(address).country == 0 && db.AttributesAt(address).asn == 0,
                      "organization-only record acquired an ASN or a country");
            }
        }
    });
    for (auto& thread : threads) thread.join();
    auto owned = db.AutonomousSystems(AF_INET);
    Check(!db.OpenDirectory((dir.path / L"missing").wstring()) && owned.size() == 4 &&
          owned[0].text == L"AS13335 — Cloudflare, Inc.",
          "caller-owned ASN strings depended on the lifetime of the mapped database");
    Check(db.Countries(AF_UNSPEC).empty() && db.AutonomousSystems(AF_UNSPEC).empty() &&
          !db.available(AF_UNSPEC), "invalid family acquired a GeoIP catalog");
    for (const auto text : {L"AS0", L"AS4294967296", L"AS13335invalid", L"AS-1", L"AS"})
        Check(GeoIp::Record(text).asn == 0, "malformed ASN acquired a numeric identifier");
    Check(GeoIp::Record(L"AU, AS4294967295, Example, Inc.").asn == UINT32_MAX,
          "32-bit ASN was truncated");
}

void TestGeoIpRuleConditions() {
    GeoIpFixture::FixtureDir dir;
    const auto only4 = dir.path / L"only4";
    const auto both = dir.path / L"both";
    std::filesystem::create_directory(only4);
    std::filesystem::create_directory(both);
    GeoIpFixture::WriteFile(only4 / L"geoipv4.bin", GeoIpFixture::Fixture(4));
    GeoIpFixture::WriteFile(both / L"geoipv4.bin", GeoIpFixture::Fixture(4));
    GeoIpFixture::WriteFile(both / L"geoipv6.bin", GeoIpFixture::Fixture(6, "CA, AS15169, Google LLC"));
    auto& db = GeoIp::Shared();
    Check(db.OpenDirectory(both.wstring()), "cannot open GeoIP rule fixtures");
    const AddrItem addresses[] = {GeoAddress(L"@COUNTRY4:AU"), GeoAddress(L"@COUNTRY6:CA"),
                                  GeoAddress(L"@ASN4:13335"), GeoAddress(L"@ASN6:15169")};
    const uint8_t bytes6[16] = {0x20, 1};
    const IpAddr ipv4 = V4(1, 1, 1, 1), ipv6 = IpAddr::Raw6(bytes6);
    const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 1, 1, 1};
    Check(!addresses[0].Matches(IpAddr::Raw6(mapped)) && addresses[1].Matches(IpAddr::Raw6(mapped)),
          "IPv4-mapped IPv6 violated the explicit rule family");
    RuleStore store;
    for (const auto& address : addresses) {
        const bool v6 = address.addr.family == AF_INET6;
        const IpAddr ip = v6 ? ipv6 : ipv4;
        const IpAddr wrongFamily = v6 ? ipv4 : ipv6;
        Check(address.Matches(ip) && !address.Matches(wrongFamily), "GeoIP condition mixed IP families");
        AddrItem wrongValue = address;
        ++wrongValue.geoValue;
        Check(!wrongValue.Matches(ip) && !(address == wrongValue), "GeoIP condition ignored its value");
        Check(!(address == AddrItem{ip, -1}), "GeoIP condition equals a literal address");
        for (uint32_t flag : {CondRemoteAddr, CondLocalAddr}) {
            Rule rule;
            rule.scope = RuleScope::Global;
            rule.conds = flag;
            rule.action = RuleAction::Block;
            (flag == CondRemoteAddr ? rule.remoteAddrs : rule.localAddrs) = {address};
            MatchQuery query = Query(Proto::Tcp, Dir::Out, ip, ip);
            Check(!rule.GeoIpUnavailable() && !rule.hasVolatileConds() &&
                  RuleStore::MatchesRuleConditions(rule, query), "GeoIP rule cannot match its endpoint");
            if (flag == CondRemoteAddr) query.remoteAddr = wrongFamily;
            else query.localAddr = wrongFamily;
            Check(!RuleStore::MatchesRuleConditions(rule, query), "GeoIP endpoint condition was ignored");
        }
        Rule rule;
        rule.scope = RuleScope::Global;
        rule.conds = CondRemoteAddr;
        rule.action = RuleAction::Block;
        rule.remoteAddrs = {address};
        store.Clear();
        store.Add(rule);
        RuleAction action = RuleAction::Allow;
        Check(store.MatchVerdict(Query(Proto::Tcp, Dir::Out, ip, ip), action) &&
              action == RuleAction::Block && !store.volatileConds(), "verdict path ignored GeoIP rule");
        Check(!store.MatchVerdict(Query(Proto::Tcp, Dir::Out, ip, wrongFamily), action),
              "verdict path broadened a GeoIP condition");
    }
    // Большой список смешивает индексируемые CIDR с живыми условиями GeoIP.
    for (const auto& address : addresses) {
        Rule rule;
        rule.scope = RuleScope::Global;
        rule.conds = CondRemoteAddr | CondLocalAddr;
        rule.action = RuleAction::Block;
        for (unsigned i = 0; i < 96; ++i)
            rule.remoteAddrs.push_back({V4(192, 0, 2, static_cast<uint8_t>(i * 2)), -1});
        rule.remoteAddrs.push_back(address);
        rule.localAddrs = rule.remoteAddrs;
        store.Clear();
        store.Add(rule);
        const bool v6 = address.addr.family == AF_INET6;
        const IpAddr ip = v6 ? ipv6 : ipv4;
        const auto query = Query(Proto::Tcp, Dir::Out, ip, ip);
        Check(Matches(store, query), "indexed address list lost a GeoIP alternative");
        db.OpenDirectory(dir.path.wstring());
        Check(!db.available() && !Matches(store, query),
              "address index retained stale GeoIP attributes");
        Check(Matches(store, Query(Proto::Tcp, Dir::Out, V4(192, 0, 2, 10), V4(192, 0, 2, 10))),
              "missing GeoIP database disabled an indexed literal address");
        Check(db.OpenDirectory(both.wstring()) && Matches(store, query),
              "address index did not restore an available GeoIP alternative");
    }
    Check(db.OpenDirectory(only4.wstring()) && db.available(AF_INET) && !db.available(AF_INET6),
          "missing family was treated as available");
    for (const auto& address : addresses) {
        Rule rule;
        rule.conds = CondRemoteAddr;
        rule.remoteAddrs = {address};
        const bool v6 = address.addr.family == AF_INET6;
        Check(rule.GeoIpUnavailable() == v6 && !rule.GeoIpUnavailable(CondLocalAddr),
              "missing-family warning is not restricted to the active endpoint");
        Check(address.Matches(v6 ? ipv6 : ipv4) == !v6, "missing family matched a GeoIP condition");
        rule.conds = CondNone;
        Check(!rule.GeoIpUnavailable(), "inactive GeoIP condition was marked unavailable");
    }
    db.OpenDirectory(dir.path.wstring());
    Rule unavailable;
    unavailable.conds = CondRemoteAddr;
    unavailable.remoteAddrs = {addresses[0], addresses[1], addresses[2], addresses[3]};
    Check(unavailable.GeoIpUnavailable() && !RuleStore::MatchesRuleConditions(unavailable,
          Query(Proto::Tcp, Dir::Out, ipv4, ipv4)), "missing database broadened an address condition");
    // Обычные адреса в том же списке остаются независимыми альтернативами.
    unavailable.remoteAddrs.push_back({ipv4, -1});
    Check(RuleStore::MatchesRuleConditions(unavailable, Query(Proto::Tcp, Dir::Out, ipv4, ipv4)),
          "missing GeoIP database disabled a literal address alternative");
}

void TestGeoIpRulePersistenceAndTranslations() {
    const wchar_t* tokens[] = {L"@COUNTRY4:AU", L"@COUNTRY6:CA", L"@ASN4:13335", L"@ASN6:4294967295"};
    RuleDb database;
    std::wstring error;
    Check(database.Open(L":memory:", error), "cannot open GeoIP persistence database");
    Rule rule;
    rule.id = 1;
    rule.scope = RuleScope::Global;
    rule.conds = CondRemoteAddr | CondLocalAddr;
    for (const auto token : tokens) {
        const auto address = GeoAddress(token);
        Check(address.Token() == token, "GeoIP token did not roundtrip");
        rule.remoteAddrs.push_back(address);
    }
    rule.localAddrs = rule.remoteAddrs;
    rule.remoteAddrs.push_back({V4(10, 0, 0, 0), 8});
    AddrItem macro;
    macro.macro = AddrMacro::DnsServers;
    rule.remoteAddrs.push_back(macro);
    Check(database.SaveAll({rule}, error), "cannot save GeoIP rule");
    std::vector<Rule> loaded;
    uint64_t maxId = 0;
    Check(database.Load(loaded, maxId, error) && loaded.size() == 1 &&
          loaded[0].localAddrs == rule.localAddrs && loaded[0].remoteAddrs == rule.remoteAddrs,
          "GeoIP conditions did not survive SQLite roundtrip without databases");
    auto duplicate = rule.remoteAddrs;
    duplicate.insert(duplicate.end(), rule.remoteAddrs.begin(), rule.remoteAddrs.end());
    DeduplicateAddresses(duplicate);
    Check(duplicate == rule.remoteAddrs, "GeoIP deduplication mixed kinds or families");
    for (const auto token : {L"@COUNTRY4:A", L"@COUNTRY4:A1", L"@COUNTRY5:US", L"@ASN6:0",
                            L"@ASN4:4294967296", L"@ASN6:-1", L"@ASN4:13335junk", L"@ASN4:"}) {
        AddrItem unchanged = rule.localAddrs[0];
        Check(!AddrItem::ParseGeoToken(token, unchanged) && unchanged == rule.localAddrs[0],
              "invalid GeoIP token was accepted or changed the output");
    }
    const UiLang previous = CurrentUiLang();
    const auto countryResource = [](UINT id, WORD language) {
        const HRSRC resource = FindResourceExW(nullptr, RT_STRING, MAKEINTRESOURCEW(id / 16 + 1), language);
        if (!resource) return std::wstring{};
        const auto* value = static_cast<const WORD*>(LockResource(LoadResource(nullptr, resource)));
        if (!value) return std::wstring{};
        for (UINT slot = 0; slot < id % 16; ++slot) value += *value + 1;
        return std::wstring(reinterpret_cast<const wchar_t*>(value + 1), *value);
    };
    size_t count = 0;
    const auto* languages = UiLangs(count);
    for (size_t i = 0; i < count; ++i) {
        SetUiLang(languages[i].lang);
        for (UINT id = IDS_GEOIP_COUNTRY_MODE_FMT; id <= IDS_GEOIP_INVALID_ASN; ++id) {
            HRSRC resource = FindResourceExW(nullptr, RT_STRING, MAKEINTRESOURCEW(id / 16 + 1),
                                           languages[i].winLangId);
            Check(resource != nullptr, "GeoIP resource block is missing for a language");
            const auto* value = static_cast<const WORD*>(LockResource(LoadResource(nullptr, resource)));
            Check(value != nullptr, "cannot read GeoIP resource block");
            for (UINT slot = 0; slot < id % 16; ++slot) value += *value + 1;
            Check(*value != 0, "GeoIP string is missing for a language");
        }
        size_t countryCount = 0;
        for (UINT offset = 0; offset < 26u * 26u; ++offset) {
            const UINT id = IDS_GEOIP_COUNTRY_BASE + offset;
            if (countryResource(id, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)).empty()) continue;
            const auto name = countryResource(id, languages[i].winLangId);
            const auto country = static_cast<uint16_t>(((L'A' + offset / 26u) << 8) | (L'A' + offset % 26u));
            Check(!name.empty() && name != GeoIp::CountryCode(country) && LocalizedCountryName(country) == name,
                  "localized country resource is missing or uses another language");
            ++countryCount;
        }
        Check(countryCount >= 250 && LocalizedCountryName(0x5a5a) == L"ZZ",
              "country resources are incomplete or unknown codes do not fall back safely");
        if (languages[i].lang == UiLang::Russian)
            Check(LocalizedCountryName(0x4155) == L"Австралия" && LocalizedCountryName(0x5255) == L"Россия",
                  "Russian country names do not follow the UI language");
        if (languages[i].lang == UiLang::English)
            Check(LocalizedCountryName(0x4155) == L"Australia" && LocalizedCountryName(0x5255) == L"Russia",
                  "English country names retained a cached translation from another language");
        for (const auto& address : rule.localAddrs) {
            const auto text = address.Text();
            Check(!text.empty() && text.find(L'%') == std::wstring::npos &&
                  text.find(address.addr.family == AF_INET ? L"IPv4" : L"IPv6") != std::wstring::npos,
                  "GeoIP condition display lost its family or format expansion");
        }
    }
    SetUiLang(previous);
}
} // namespace
