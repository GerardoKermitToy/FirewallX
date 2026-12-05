#include "GeoIp.h"
#include "geoip/GeoIpConvert.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <vector>

#include "geoip_fixture.h"

namespace {
using namespace GeoIpFixture;

Bytes ReadFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    Check(static_cast<bool>(input), "cannot read fixture");
    return { std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>() };
}

void RunRecordTests() {
    struct Case { const wchar_t* text; uint16_t country; const wchar_t* details; };
    const Case cases[] = {
        {L"AU, AS13335, Cloudflare, Inc.", 0x4155, L"AS13335\nCloudflare, Inc."},
        {L"CA, AS13335", 0x4341, L"AS13335"},
        {L"US", 0x5553, L""},
        {L"DE, Example, GmbH", 0x4445, L"Example, GmbH"},
        {L"AS13335, Cloudflare, Inc.", 0, L"AS13335\nCloudflare, Inc."},
        {L"Cloudflare, Inc.", 0, L"Cloudflare, Inc."},
        {L"A1, AS13335, Proxy, Inc.", 0, L"AS13335\nProxy, Inc."},
        {L"A2", 0, L""}, {L"O1", 0, L""}, {L"", 0, L""}
    };
    for (const auto& value : cases) {
        const GeoIp::Record record(value.text);
        Check(record.text == value.text && record.country == value.country &&
              record.details == value.details, "incorrect cached country or tooltip parsing");
    }
}

void RunFixtureTests() {
    FixtureDir dir;
    GeoIp db;
    Check(!db.OpenDirectory(dir.path.wstring()) && !db.available(), "empty directory must disable GeoIP");
    WriteFile(dir.path / L"geoipv4.mmdb", Bytes{ 0, 1, 2 });
    Check(!db.OpenDirectory(dir.path.wstring()), "MMDB files must not enable GeoIP");
    WriteFile(dir.path / L"geoipv4.bin", Fixture(4));
    Check(db.OpenDirectory(dir.path.wstring()), "IPv4 database alone must be usable");
    const uint8_t a[] = { 1, 1, 1, 1 };
    const uint8_t b[] = { 8, 8, 8, 8 };
    const uint8_t noMatch[] = { 192, 0, 2, 1 };
    uint8_t v6[16] = { 0x20, 0x01 };
    uint8_t mapped[16] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff,1,1,1,1 };
    auto first = db.Lookup(IpAddr::Raw4(a));
    auto second = db.Lookup(IpAddr::Raw4(a));
    auto mappedText = db.Lookup(IpAddr::Raw6(mapped));
    Check(first && first->text == L"AU, AS13335, Cloudflare, Inc.", "incorrect IPv4 result");
    Check(first == second && first == mappedText && db.cacheSize() == 1, "same address must share one cache entry");
    auto other = db.Lookup(IpAddr::Raw4(b));
    Check(other && other->text == first->text && db.cacheSize() == 2, "different addresses need separate entries");
    auto missing = db.Lookup(IpAddr::Raw4(noMatch));
    auto unavailable = db.Lookup(IpAddr::Raw6(v6));
    Check(missing && missing->text.empty() && unavailable && unavailable->text.empty(), "missing data must be empty");
    Check(db.cacheSize() == 4, "negative results should also be cached");
    first.reset(); second.reset();
    Check(db.cacheSize() == 4, "cache entry must survive until its last row disappears");
    mappedText.reset(); other.reset(); missing.reset(); unavailable.reset();
    Check(db.cacheSize() == 0, "cache entries must disappear with the last row");

    WriteFile(dir.path / L"geoipv6.bin", Fixture(6));
    Check(db.OpenDirectory(dir.path.wstring()), "both fixtures must open");
    auto ipv6 = db.Lookup(IpAddr::Raw6(v6));
    Check(ipv6 && ipv6->text == L"CA, AS13335, Cloudflare, Inc.", "incorrect IPv6 result");
    db.OpenDirectory((dir.path / L"missing").wstring());
    ipv6.reset();

    WriteFile(dir.path / L"geoipv4.bin", Bytes{ 0, 1, 2 });
    WriteFile(dir.path / L"geoipv6.bin", Bytes{ 3, 4, 5 });
    Check(!db.OpenDirectory(dir.path.wstring()), "corrupt files must not enable GeoIP");
    auto wrongFamily = Fixture(6);
    WriteFile(dir.path / L"geoipv4.bin", wrongFamily);
    Check(!db.OpenDirectory(dir.path.wstring()), "wrong IP family must not enable GeoIP");
    auto badIndex = Fixture(4);
    GeoIpFormat::Write32(badIndex.data() + GeoIpFormat::HeaderSize + 0x0101u * 4, UINT32_MAX);
    WriteFile(dir.path / L"geoipv4.bin", badIndex);
    Check(db.OpenDirectory(dir.path.wstring()), "header of fixture should be accepted");
    Check(db.Lookup(IpAddr::Raw4(a))->text.empty(), "invalid index must not read outside the file");
    db.OpenDirectory((dir.path / L"missing").wstring());
    auto badText = Fixture(4);
    const size_t entries = GeoIpFormat::HeaderSize + GeoIpFormat::IndexSize;
    GeoIpFormat::Write32(badText.data() + entries + 4, UINT32_MAX);
    WriteFile(dir.path / L"geoipv4.bin", badText);
    Check(db.OpenDirectory(dir.path.wstring()), "header of fixture should be accepted");
    Check(db.Lookup(IpAddr::Raw4(a))->text.empty(), "invalid text offset must not read outside the file");

    // Числовой путь не создаёт каталог или записи подсказок и сохраняет строгую проверку UTF-8.
    for (const auto text : {std::string("AU, AS13335, Unicode \xd0\x9e\xd1\x80\xd0\xb3"),
                            std::string("AU, AS13335, Invalid \xff")}) {
        db.OpenDirectory((dir.path / L"missing").wstring());
        WriteFile(dir.path / L"geoipv4.bin", Fixture(4, text));
        Check(db.OpenDirectory(dir.path.wstring()), "cannot open direct numeric fixture");
        const auto fields = db.AttributesAt(IpAddr::Raw4(a));
        const bool valid = text.back() != static_cast<char>(0xff);
        Check(fields.country == (valid ? 0x4155 : 0) && fields.asn == (valid ? 13335u : 0u),
              "direct attributes accepted invalid UTF-8 or lost numeric fields");
        Check(db.cacheSize() == 0, "numeric lookup populated the tooltip cache");
        const auto systems = db.AutonomousSystems(AF_INET);
        Check(systems.size() == (valid ? 1u : 0u) && (!valid ||
              systems[0].text == L"AS13335 — Unicode Орг"), "ASN catalog lost UTF-8 organization text");
        Check(db.cacheSize() == 0, "building a caller-owned catalog populated the shared tooltip cache");
    }
}

void RunConverterTests() {
    FixtureDir dir;
    WriteLegacy(dir.path, 4);
    WriteLegacy(dir.path, 6);
    GeoIpConvert::Convert(dir.path, 4);
    GeoIpConvert::Convert(dir.path, 6);
    GeoIp db;
    Check(db.OpenDirectory(dir.path.wstring()), "converted databases must open");
    const auto check4 = [&db](uint8_t first, const wchar_t* expected) {
        const uint8_t address[] = { first, 0, 0, 0 };
        const auto text = db.Lookup(IpAddr::Raw4(address));
        Check(text && text->text == expected, "converted IPv4 range is incorrect");
    };
    const auto check6 = [&db](uint8_t first, const wchar_t* expected) {
        const uint8_t address[16] = { first };
        const auto text = db.Lookup(IpAddr::Raw6(address));
        Check(text && text->text == expected, "converted IPv6 range is incorrect");
    };
    check4(0, L"AU, AS13335, Cloudflare, Inc.");
    check4(63, L"AU, AS13335, Cloudflare, Inc.");
    check4(64, L"AU, AS15169, Google LLC");
    check4(127, L"AU, AS15169, Google LLC");
    check4(128, L"US");
    check4(191, L"US");
    check4(192, L"");
    check4(255, L"");
    check6(0, L"AU, AS13335, Cloudflare, Inc.");
    check6(64, L"AU, AS15169, Google LLC");
    check6(128, L"US");
    check6(192, L"");

    // Открытое отображение может запрещать замену: старый файл при этом сохраняется.
    const auto original = ReadFile(dir.path / L"geoipv4.bin");
    bool replaced = true;
    try { GeoIpConvert::Convert(dir.path, 4, true); }
    catch (const std::exception&) { replaced = false; }
    check4(0, L"AU, AS13335, Cloudflare, Inc.");
    if (!replaced)
        Check(ReadFile(dir.path / L"geoipv4.bin") == original, "locked database must not be damaged");
    db.OpenDirectory((dir.path / L"missing").wstring());
    if (!replaced) GeoIpConvert::Convert(dir.path, 4, true);
    GeoIpConvert::Convert(dir.path, 6, true);
    Check(db.OpenDirectory(dir.path.wstring()), "DB-IP databases must open");
    check4(0, L"CA, AS13335, Cloudflare, Inc.");
    check6(0, L"CA, AS13335, Cloudflare, Inc.");

    const auto before = ReadFile(dir.path / L"geoipv4.bin");
    WriteFile(dir.path / L"GeoIPOrg.dat", Bytes{ 0, 1, 2 });
    bool failed = false;
    try { GeoIpConvert::Convert(dir.path, 4, true); }
    catch (const std::exception&) { failed = true; }
    Check(failed && ReadFile(dir.path / L"geoipv4.bin") == before,
          "failed conversion must preserve the existing database");
}

void RunRealTests(const std::filesystem::path& directory) {
    GeoIp db;
    Check(db.OpenDirectory(directory.wstring()), "real GeoIP files unavailable");
    const uint8_t v4[] = { 1, 1, 1, 1 };
    const uint8_t v6[] = { 0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x11,0x11 };
    const auto a = db.Lookup(IpAddr::Raw4(v4));
    const auto b = db.Lookup(IpAddr::Raw6(v6));
    // Страна anycast-адреса зависит от источника базы и может отсутствовать.
    Check(a && a->details == L"AS13335\nCloudflare, Inc.", "unexpected real IPv4 ASN or organization");
    Check(b && b->details == L"AS13335\nCloudflare, Inc.", "unexpected real IPv6 ASN or organization");
}
} // namespace

int main(int argc, char** argv) {
    try {
        RunRecordTests();
        RunFixtureTests();
        RunConverterTests();
        if (argc > 1) RunRealTests(std::filesystem::path(argv[1]));
        std::cout << "GeoIP tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "GeoIP tests failed: " << e.what() << '\n';
        return 1;
    }
}
