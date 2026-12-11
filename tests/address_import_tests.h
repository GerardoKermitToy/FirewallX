#pragma once
#include "../AddressImport.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace AddressImportTests {
namespace Detail {

inline void Require(bool condition, const char* message) {
    if (condition) return;
    std::fprintf(stderr, "address import: %s\n", message);
    std::exit(1);
}

inline IpAddr Ip(const wchar_t* text) {
    IpAddr result;
    Require(ParseIpAddr(text, result), "invalid test address");
    return result;
}

inline AddrItem Item(const wchar_t* text, int prefix = -1) { return {Ip(text), prefix}; }

inline bool SameValue(const AddrItem& a, const AddrItem& b) {
    return a.addr.family == b.addr.family && std::memcmp(a.addr.b, b.addr.b, sizeof(a.addr.b)) == 0 &&
        a.prefix == b.prefix && a.macro == b.macro && a.geo == b.geo && a.geoValue == b.geoValue;
}

inline void SameValues(const std::vector<AddrItem>& a, const std::vector<AddrItem>& b) {
    Require(a.size() == b.size(), "unexpected number of addresses");
    for (size_t i = 0; i < a.size(); ++i)
        Require(SameValue(a[i], b[i]), "address values or aggregation order changed");
}

inline void Expect(std::string_view bytes, std::initializer_list<AddrItem> expected) {
    SameValues(AddressImport::Parse(bytes), std::vector<AddrItem>(expected));
}

inline void TestExpressions() {
    Expect("192.168.37.215", {Item(L"192.168.37.215")});
    Expect("192.168.37.215/27", {Item(L"192.168.37.192", 27)});
    Expect("192.168.37.215/255.255.255.224", {Item(L"192.168.37.192", 27)});
    Expect("192.168.37.192 - 192.168.37.223", {Item(L"192.168.37.192", 27)});
    Expect("081.122.089.112 - 081.122.089.119 , 000 , ", {Item(L"81.122.89.112", 29)});
    Expect("000.008.009.010 / 255.255.255.000", {Item(L"0.8.9.0", 24)});
    Expect("note=(192.0.2.129 / 00000025), # 198.51.100.1", {Item(L"192.0.2.128", 25)});
    Expect("word; 999.1.2.3; address=198.51.100.4, 192.0.2.1", {Item(L"198.51.100.4")});
    Expect("bad=1.2.3.4/999; good=203.0.113.8", {Item(L"203.0.113.8")});
    Expect("router.example - 192.0.2.1", {Item(L"192.0.2.1")});
    Expect("router.example: 192.0.2.1", {Item(L"192.0.2.1")});
    Expect("123.router.example-192.0.2.1; 198.51.100.1", {Item(L"192.0.2.1")});
    Expect("router-example.net \t-\t 192.0.2.1", {Item(L"192.0.2.1")});
    Expect("router.example \xE2\x80\x93 192.0.2.1", {Item(L"192.0.2.1")});
    Expect("router.example \xE2\x80\x94 192.0.2.1", {Item(L"192.0.2.1")});
    Expect("router.example / 192.0.2.1", {Item(L"192.0.2.1")});
    Expect("router.example - 192.0.2.129/25; 198.51.100.1", {Item(L"192.0.2.128", 25)});
    Expect("router.example - 192.0.2.0 - 192.0.2.3", {Item(L"192.0.2.0", 30)});
    Expect("router.example - [2001:db8::1]", {Item(L"2001:db8::1")});
    Expect("router.example - 2001:db8::1/64", {Item(L"2001:db8::", 64)});
    Expect("router.example - 2001:db8:: - 2001:db8::3", {Item(L"2001:db8::", 126)});
    Expect("router.example - 192.0.2.1/33; 198.51.100.1", {Item(L"198.51.100.1")});
    Expect("192.0.2.1 // 192.0.2.2", {Item(L"192.0.2.1")});
    Expect("192.0.2.1 /* comment with 192.0.2.2 */", {Item(L"192.0.2.1")});
    Expect("[2001:0DB8:0000:0000:0000:0000:0000:0001]", {Item(L"2001:db8::1")});
    Expect("[2001:DB8:1234:5678:90ab:cdef:0123:4567] / 64", {Item(L"2001:db8:1234:5678::", 64)});
    Expect("2001:db8:1234:5678::9/ffff:ffff:ffff:ffff::", {Item(L"2001:db8:1234:5678::", 64)});
    Expect("2001:db8::1/ff80::", {Item(L"2000::", 9)});
    Expect("2001:db8::1/::", {Item(L"::", 0)});
    Expect("2001:db8::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", {Item(L"2001:db8::1", 128)});
    Expect("192.0.2.1/0", {Item(L"0.0.0.0", 0)});
    Expect("192.0.2.1/32", {Item(L"192.0.2.1", 32)});
    Expect("2001:db8::1/0", {Item(L"::", 0)});
    Expect("2001:db8::1/128", {Item(L"2001:db8::1", 128)});
    Expect("2001:db8::9/17", {Item(L"2001::", 17)});
    Expect("192.0.2.1/0.0.0.0", {Item(L"0.0.0.0", 0)});
    Expect("::FFFF:192.000.002.128", {Item(L"::ffff:192.0.2.128")});
    Expect("::ffff:192.0.2.129/120", {Item(L"::ffff:192.0.2.0", 120)});
    Expect("[fe80::1%12]", {Item(L"fe80::1")});
    Expect("fe80::abcd%eth0/64", {Item(L"fe80::", 64)});
    Expect("192.0.2.7\xE2\x80\x93" "192.0.2.8", {Item(L"192.0.2.7", 32), Item(L"192.0.2.8", 32)});
    Expect("[2001:db8::8] \xE2\x80\x94 [2001:db8::f]", {Item(L"2001:db8::8", 125)});
    Expect("::\r\n0:0:0:0:0:0:0:0/128\r\n[::]/128\n:: - ::", {Item(L"::")});
    Expect("192.168.37.215\n192.168.37.215/32\n192.168.37.222/27\n"
           "192.168.37.192/255.255.255.224\n192.168.37.192 - 192.168.37.223",
           {Item(L"192.168.37.192", 27)});
    Expect("192.0.2.1\r192.0.2.2\n192.0.2.3\r\n192.0.2.4",
           {Item(L"192.0.2.1"), Item(L"192.0.2.2", 31), Item(L"192.0.2.4")});
    Expect("192.0.2.1 192.0.2.2\n203.0.113.1,203.0.113.2", {Item(L"192.0.2.1"), Item(L"203.0.113.1")});
    Expect("\r\n\r\nnoise with no addresses\n", {});
    Expect({}, {});
}

inline void TestRejectedExpressions() {
    const std::string_view invalid[] = {
        "999.192.168.1.1", "192.168.1.1.2", "1234.1.2.3.4", "1.2.3", "1.2.3.256",
        "x192.0.2.1", "192.0.2.1bad", "+192.0.2.1", "2001::g", "1:2:3:4:5:6:7:8:9",
        "2001:db8::1::2", "bad::2001:db8::1::", "::ffff:999.192.0.2.1", "::ffff:192.0.2.256",
        "192.0.2.1/33", "192.0.2.1/-1", "192.0.2.1/+24", "192.0.2.1/",
        "192.0.2.1/99999999999999999999999", "192.0.2.1/24junk", "192.0.2.1/255.0.255.0",
        "192.0.2.1/255.255.255.1", "192.0.2.1/ffff:ffff::", "2001:db8::1/129",
        "2001:db8::1/-1", "2001:db8::1/255.255.255.0", "2001:db8::1/ffff:fffe:ffff::",
        "192.0.2.2-192.0.2.1", "2001:db8::2-2001:db8::1", "192.0.2.1-2001:db8::1",
        "2001:db8::1-192.0.2.1", "192.0.2.1-", "192.0.2.1-not_an_ip",
        "999.1.2.3-192.0.2.1", "999.1.2.3 - 192.0.2.1", "+192.0.2.1 - 192.0.2.2",
        "2001:db8::1:: - 2001:db8::2", "192.0.2.1--192.0.2.2", "192.0.2.1/24-192.0.2.2",
        "192.0.2.1-192.0.2.2/24", "192.0.2.1/24/25", "192.0.2.1//24", "[2001:db8::1]bad",
        "[2001:db8::1]:443", "[2001:db8::1", "fe80::1%", "fe80::1%a%b", "192.0.2.1%12",
        "fe80::1%eth-0", "2001:db8::1/ffff:ffff::%12"
    };
    for (const auto text : invalid) {
        if (AddressImport::Parse(text).empty()) continue;
        std::fprintf(stderr, "unexpectedly accepted: %.*s\n", static_cast<int>(text.size()), text.data());
        Require(false, "malformed expression was partially accepted");
    }
    Expect("192.0.2.1/255.0.255.0; 198.51.100.10", {Item(L"198.51.100.10")});
    Expect("192.0.2.2 - 192.0.2.1; [2001:db8::9]", {Item(L"2001:db8::9")});
}

inline bool Increment(IpAddr& address) {
    for (size_t i = address.len(); i > 0; --i)
        if (++address.b[i - 1] != 0) return true;
    return false;
}

inline void CheckRange(std::string_view expression, const IpAddr& first, const IpAddr& last, size_t count) {
    const auto blocks = AddressImport::Parse(expression);
    Require(blocks.size() == count, "range is not a minimal CIDR cover");
    IpAddr next = first;
    for (size_t i = 0; i < blocks.size(); ++i) {
        const auto& block = blocks[i];
        Require(block.addr == next && block.prefix >= 0 && block.prefix <= static_cast<int>(next.len() * 8),
                "range contains a gap, overlap, wrong family or invalid prefix");
        IpAddr network = block.addr, end = block.addr;
        ApplyPrefix(network, block.prefix, false);
        ApplyPrefix(end, block.prefix, true);
        Require(network == block.addr && end.Cmp(last) <= 0, "range block is unaligned or oversized");
        if (block.prefix) {
            IpAddr parent = block.addr, parentEnd = block.addr;
            ApplyPrefix(parent, block.prefix - 1, false);
            ApplyPrefix(parentEnd, block.prefix - 1, true);
            Require(parent != block.addr || parentEnd.Cmp(last) > 0, "range block is unnecessarily small");
        }
        if (i + 1 == blocks.size()) Require(end == last, "range does not reach its final address");
        else {
            next = end;
            Require(Increment(next), "range overflowed before its end");
        }
    }
}

inline void TestRanges() {
    Expect("192.0.2.1 - 192.0.2.14", {Item(L"192.0.2.1", 32), Item(L"192.0.2.2", 31),
        Item(L"192.0.2.4", 30), Item(L"192.0.2.8", 30), Item(L"192.0.2.12", 31), Item(L"192.0.2.14", 32)});
    Expect("2001:db8::1 - 2001:db8::e", {Item(L"2001:db8::1", 128), Item(L"2001:db8::2", 127),
        Item(L"2001:db8::4", 126), Item(L"2001:db8::8", 126), Item(L"2001:db8::c", 127), Item(L"2001:db8::e", 128)});
    Expect("192.0.2.255 - 192.0.3.0", {Item(L"192.0.2.255", 32), Item(L"192.0.3.0", 32)});
    Expect("::ffff - ::1:0", {Item(L"::ffff", 128), Item(L"::1:0", 128)});
    Expect("::FFFF:192.000.002.128 - ::ffff:192.0.2.135", {Item(L"::ffff:192.0.2.128", 125)});
    Expect("::ffff:ffff:ffff:ffff - 0:0:0:1::", {Item(L"::ffff:ffff:ffff:ffff", 128), Item(L"0:0:0:1::", 128)});
    Expect("255.255.255.255-255.255.255.255", {Item(L"255.255.255.255", 32)});
    Expect("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
           {Item(L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128)});
    Expect("255.255.255.254-255.255.255.255", {Item(L"255.255.255.254", 31)});
    Expect("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
           {Item(L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", 127)});
    CheckRange("0.0.0.0-255.255.255.255", Ip(L"0.0.0.0"), Ip(L"255.255.255.255"), 1);
    CheckRange("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Ip(L"::"), Ip(L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 1);
    CheckRange("0.0.0.1-255.255.255.254", Ip(L"0.0.0.1"), Ip(L"255.255.255.254"), 62);
    CheckRange("::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", Ip(L"::1"), Ip(L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"), 254);
}

inline void TestAggregation() {
    Expect("192.168.37.192 - 192.168.37.223\n192.168.37.223 - 192.168.37.255",
           {Item(L"192.168.37.192", 26)});
    Expect("192.168.37.223 - 192.168.37.255\n192.168.37.192 - 192.168.37.223",
           {Item(L"192.168.37.192", 26)});
    Expect("192.168.37.224/27\n192.168.37.192/27", {Item(L"192.168.37.192", 26)});
    Expect("192.168.37.215\n192.168.37.215/32\n192.168.37.192/26\n192.168.37.224/27",
           {Item(L"192.168.37.192", 26)});
    Expect("192.0.2.192/26\n192.0.2.64/26\n192.0.2.128/26\n192.0.2.0/26",
           {Item(L"192.0.2.0", 24)});
    Expect("192.0.2.1\n192.0.2.0", {Item(L"192.0.2.0", 31)});
    Expect("192.0.2.0\n192.0.2.2", {Item(L"192.0.2.0"), Item(L"192.0.2.2")});
    Expect("192.0.2.64/26\n192.0.2.128/26", {Item(L"192.0.2.64", 26), Item(L"192.0.2.128", 26)});
    Expect("192.0.2.1-192.0.2.6\n192.0.2.6-192.0.2.14", {Item(L"192.0.2.1", 32),
        Item(L"192.0.2.2", 31), Item(L"192.0.2.4", 30), Item(L"192.0.2.8", 30),
        Item(L"192.0.2.12", 31), Item(L"192.0.2.14", 32)});
    Expect("10.0.1.0-10.0.1.255\n10.0.0.0-10.0.0.255", {Item(L"10.0.0.0", 23)});
    Expect("255.255.255.255\n128.0.0.0/1\n0.0.0.0/1", {Item(L"0.0.0.0", 0)});
    Expect("255.255.255.255\n0.0.0.0", {Item(L"0.0.0.0"), Item(L"255.255.255.255")});
    Expect("255.255.255.255\n255.255.255.254", {Item(L"255.255.255.254", 31)});
    Expect("192.0.2.1/32\n192.0.2.1", {Item(L"192.0.2.1", 32)});
    Expect("2001:db8::df-2001:db8::ff\n2001:db8::c0-2001:db8::df",
           {Item(L"2001:db8::c0", 122)});
    Expect("2001:db8::c0/122\n2001:db8::40/122\n2001:db8::80/122\n2001:db8::/122",
           {Item(L"2001:db8::", 120)});
    Expect("2001:db8::1\n2001:db8::", {Item(L"2001:db8::", 127)});
    Expect("2001:db8::\n2001:db8::2", {Item(L"2001:db8::"), Item(L"2001:db8::2")});
    Expect("2001:db8:0:0:8000::/65\n2001:db8::/65", {Item(L"2001:db8::", 64)});
    Expect("2001:db8:0:1::/64\n2001:db8::/64", {Item(L"2001:db8::", 63)});
    Expect("2001:db8::1/128\n2001:db8::1", {Item(L"2001:db8::1", 128)});
    Expect("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\nffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
           {Item(L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", 127)});
    Expect("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n8000::/1\n::/1", {Item(L"::", 0)});
    Expect("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n::",
           {Item(L"::"), Item(L"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")});
    Expect("::ffff:192.0.2.1\n192.0.2.1\n::ffff:192.0.2.0/120\n192.0.2.0/24",
           {Item(L"192.0.2.0", 24), Item(L"::ffff:192.0.2.0", 120)});
}

inline void TestAggregationCoverage() {
    uint32_t random = 0x9F38AB12;
    for (unsigned trial = 0; trial < 24; ++trial) {
        std::array<std::array<bool, 256>, 2> expected{};
        std::string input;
        for (unsigned family = 0; family < 2; ++family) {
            const IpAddr base = Ip(family ? L"2001:db8::" : L"192.0.2.0");
            const size_t lastByte = base.len() - 1;
            for (unsigned i = 0; i < trial * 2 + 1; ++i) {
                random = random * 1664525u + 1013904223u;
                unsigned first = (random >> 16) & 255, last = first;
                IpAddr address = base;
                address.b[lastByte] = static_cast<uint8_t>(first);
                input += WideToUtf8(IpToPlainString(address));
                if (i % 3 == 1) {
                    const unsigned hostBits = (random >> 8) % 5;
                    first &= ~((1u << hostBits) - 1);
                    last = first + (1u << hostBits) - 1;
                    input += "/" + std::to_string(base.len() * 8 - hostBits);
                } else if (i % 3 == 2) {
                    last = std::min(255u, first + ((random >> 8) & 15));
                    address.b[lastByte] = static_cast<uint8_t>(last);
                    input += "-" + WideToUtf8(IpToPlainString(address));
                }
                input += '\n';
                for (unsigned value = first; value <= last; ++value) expected[family][value] = true;
            }
        }
        const auto blocks = AddressImport::Parse(input);
        std::string repeated;
        for (size_t i = 0; i < blocks.size(); ++i) {
            const auto& block = blocks[i];
            repeated += WideToUtf8(block.Text()) + '\n';
            const auto prefix = [](const AddrItem& item) {
                return item.prefix < 0 ? static_cast<int>(item.addr.len() * 8) : item.prefix;
            };
            if (i) {
                Require(blocks[i - 1].addr.Cmp(block.addr) < 0, "aggregated subnets are not sorted");
                Require(prefix(block) != prefix(blocks[i - 1]) || prefix(block) == 0 ||
                    !IpMatchesPrefix(block.addr, blocks[i - 1].addr, prefix(block) - 1),
                    "aggregated subnets still contain mergeable siblings");
            }
            const unsigned family = block.addr.family == AF_INET6 ? 1u : 0u;
            Require(prefix(block) >= (family ? 120 : 24) &&
                IpMatchesPrefix(block.addr, Ip(family ? L"2001:db8::" : L"192.0.2.0"), family ? 120 : 24),
                "aggregation added addresses outside the imported ranges");
        }
        for (unsigned family = 0; family < 2; ++family) {
            IpAddr address = Ip(family ? L"2001:db8::" : L"192.0.2.0");
            for (unsigned value = 0; value < 256; ++value) {
                address.b[address.len() - 1] = static_cast<uint8_t>(value);
                const auto matches = std::count_if(blocks.begin(), blocks.end(), [&](const AddrItem& block) {
                    return block.Matches(address);
                });
                Require(matches == (expected[family][value] ? 1 : 0),
                        "aggregation lost an address, added an address or retained an overlap");
            }
        }
        SameValues(AddressImport::Parse(repeated), blocks);
    }
}

inline std::string WideBytes(std::u32string_view text, unsigned width, bool bigEndian, bool bom) {
    std::string result;
    const auto unit = [&](uint32_t value) {
        for (unsigned i = 0; i < width; ++i)
            result.push_back(static_cast<char>((value >> ((bigEndian ? width - i - 1 : i) * 8)) & 0xFF));
    };
    if (bom) unit(0xFEFF);
    for (const char32_t c : text) {
        const auto value = static_cast<uint32_t>(c);
        if (width == 2 && value >= 0x10000 && value <= 0x10FFFF) {
            unit(0xD800 + ((value - 0x10000) >> 10));
            unit(0xDC00 + ((value - 0x10000) & 0x3FF));
        } else unit(value);
    }
    return result;
}

inline void TestEncodings() {
    const auto expected = std::vector<AddrItem>{Item(L"192.0.2.7", 32), Item(L"192.0.2.8", 32),
                                               Item(L"192.0.2.128", 25), Item(L"2001:db8::", 64)};
    const std::u32string text = U"Мусор 192.0.2.129/25\r\n[2001:db8::9]/ffff:ffff:ffff:ffff::\r"
                                U"192.0.2.7 – 192.0.2.8\n";
    for (const unsigned width : {2u, 4u}) {
        for (const bool bigEndian : {false, true}) {
            for (const bool bom : {false, true}) {
                SameValues(AddressImport::Parse(WideBytes(text, width, bigEndian, bom)), expected);
                Expect(WideBytes(U"::", width, bigEndian, bom), {Item(L"::")});
                std::u32string fake = U"not an address: ";
                for (const char c : std::string_view("203.0.113.7")) fake.push_back(static_cast<char32_t>(0x100 + c));
                fake += U"\n192.0.2.11\n";
                Expect(WideBytes(fake, width, bigEndian, bom), {Item(L"192.0.2.11")});
                // Непарный surrogate, невозможный scalar и неполный последний
                // code unit не должны превращаться в цифры или отвергать файл.
                std::u32string damaged = U"junk ";
                damaged.push_back(0xD831);
                damaged.push_back(0xDC2E);
                if (width == 4) damaged.push_back(0x110031);
                damaged += U"\n192.0.2.12";
                auto bytes = WideBytes(damaged, width, bigEndian, bom);
                bytes.push_back('\x31');
                Expect(bytes, {Item(L"192.0.2.12")});
                Expect(WideBytes(U"\U0001F642 192.0.2.13\r\n", width, bigEndian, bom), {Item(L"192.0.2.13")});
                if (!bom) {
                    // Адрес находится далеко за начальной выборкой и не в
                    // хвосте файла: кодировку нельзя угадывать лишь по краям.
                    std::u32string longPreamble(12000, U'б');
                    longPreamble += U"\r\n192.0.2.77\r\n";
                    longPreamble.append(12000, U'б');
                    Expect(WideBytes(longPreamble, width, bigEndian, false), {Item(L"192.0.2.77")});
                    std::u32string shortAddress(12000, U'б');
                    shortAddress += U"\n::";
                    Expect(WideBytes(shortAddress, width, bigEndian, false), {Item(L"::")});
                }
            }
        }
    }
    Expect("\xEF\xBB\xBF" "noise \xD0\x9C\xD1\x83\xD1\x81\xD0\xBE\xD1\x80 192.0.2.1",
           {Item(L"192.0.2.1")});
    Expect("junk \xFF\xC0\xAF\xED\xA0\x80 192.0.2.2", {Item(L"192.0.2.2")});
    for (const auto legacy : {"\xCF\xF0\xE8\xE2\xE5\xF2", "\xE9\xF6\xFC", "\x8F\xE0\xA8\xA2\xA5\xE2", "\xF0\xD2\xC9\xD7\xC5\xD4"})
        Expect(std::string(legacy) + " 198.51.100.3; " + legacy, {Item(L"198.51.100.3")});
    Expect(std::string("192.0.") + '\0' + "2.1\n198.51.100.4", {Item(L"198.51.100.4")});
    Expect(std::string("192.0.") + '\xFF' + "2.1\n198.51.100.5", {Item(L"198.51.100.5")});
    Expect(std::string("192.0.2.6") + '\0' + "192.0.2.7", {Item(L"192.0.2.6")});
}

inline void TestExistingDeduplication() {
    auto host = Item(L"192.0.2.19");
    host.addr.b[15] = 0xA5;
    host.geoValue = 123;
    auto host32 = Item(L"192.0.2.19", 32);
    auto beyond32 = Item(L"192.0.2.19", 1000);
    auto negative = Item(L"192.0.2.19", -9);
    auto subnet = Item(L"192.0.2.211", 25);
    auto sameSubnet = Item(L"192.0.2.129", 25);
    auto subnet6 = Item(L"2001:db8:1234:5678:abcd::1", 67);
    auto sameSubnet6 = Item(L"2001:db8:1234:5678:afff::9", 67);
    auto macro = Item(L"192.0.2.1", 17);
    macro.macro = AddrMacro::DnsServers;
    auto sameMacro = Item(L"2001:db8::1", 111);
    sameMacro.macro = AddrMacro::DnsServers;
    sameMacro.geoValue = 987;
    auto otherMacro = macro;
    otherMacro.macro = AddrMacro::LocalNetwork;
    auto geo = Item(L"192.0.2.1", 12);
    geo.geo = AddrItem::GeoKind::Country;
    geo.geoValue = 0x5553;
    auto sameGeo = Item(L"203.0.113.1", 31);
    sameGeo.geo = geo.geo;
    sameGeo.geoValue = geo.geoValue;
    sameGeo.macro = AddrMacro::Gateways;
    auto geo6 = sameGeo;
    geo6.addr.family = AF_INET6;
    auto asn = geo;
    asn.geo = AddrItem::GeoKind::Asn;
    auto otherCountry = geo;
    ++otherCountry.geoValue;
    const std::vector<AddrItem> expected{host, subnet, Item(L"192.0.2.0", 24), Item(L"192.0.2.128", 26),
        subnet6, Item(L"2001:db8::1"), macro, otherMacro, geo, geo6, asn, otherCountry};
    auto values = std::vector<AddrItem>{host, host32, beyond32, negative, subnet, sameSubnet,
        expected[2], expected[3], subnet6, sameSubnet6, expected[5], Item(L"2001:db8::1", 128),
        macro, sameMacro, otherMacro, geo, sameGeo, geo6, asn, otherCountry};
    DeduplicateAddresses(values);
    SameValues(values, expected);
    DeduplicateAddresses(values);
    SameValues(values, expected);
    std::vector<AddrItem> families{Item(L"192.0.2.1"), Item(L"::ffff:192.0.2.1")};
    auto macro4 = macro, macro6 = macro;
    macro4.macro = AddrMacro::DnsServersIpv4;
    macro6.macro = AddrMacro::DnsServersIpv6;
    families.push_back(macro4);
    families.push_back(macro6);
    const auto separate = families;
    families.insert(families.end(), separate.begin(), separate.end());
    DeduplicateAddresses(families);
    SameValues(families, separate);
    std::vector<AddrItem> empty;
    DeduplicateAddresses(empty);
    Require(empty.empty(), "empty deduplication changed the list");

    // Небольшой квадратичный эталон проверяет точную старую семантику, в том
    // числе смешанные/необычные значения полей и неиспользуемый хвост IPv4.
    uint32_t random = 0x34871521;
    std::vector<AddrItem> input;
    for (unsigned i = 0; i < 1600; ++i) {
        random = random * 1664525u + 1013904223u;
        AddrItem value = expected[(random >> 8) % expected.size()];
        value.addr.b[15] = static_cast<uint8_t>(random);
        if ((random & 7) == 0) value.prefix = static_cast<int>((random >> 16) % 140) - 5;
        if ((random & 15) == 1) value.addr.family = AF_UNSPEC;
        if ((random & 15) == 2) value.macro = AddrMacro::DnsServers;
        input.push_back(value);
    }
    std::vector<AddrItem> reference;
    for (const auto& value : input)
        if (std::find(reference.begin(), reference.end(), value) == reference.end()) reference.push_back(value);
    DeduplicateAddresses(input);
    SameValues(input, reference);
}

class TemporaryFile {
public:
    TemporaryFile() {
        wchar_t directory[MAX_PATH]{};
        const DWORD length = GetTempPathW(MAX_PATH, directory);
        Require(length > 0 && length < MAX_PATH, "cannot get temporary directory");
        wchar_t path[MAX_PATH]{};
        Require(GetTempFileNameW(directory, L"aim", 0, path) != 0, "cannot create temporary file");
        path_ = path;
    }
    ~TemporaryFile() { DeleteFileW(path_.c_str()); }
    const std::wstring& Path() const { return path_; }
    void Write(std::string_view bytes) const {
        const HANDLE file = CreateFileW(path_.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
        Require(file != INVALID_HANDLE_VALUE, "cannot open temporary file for writing");
        DWORD written = 0;
        const bool success = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) != FALSE;
        const bool closed = CloseHandle(file) != FALSE;
        Require(success && written == bytes.size() && closed, "cannot write temporary file");
    }
private:
    std::wstring path_;
};

inline void TestLoadFile() {
    TemporaryFile file;
    auto original = std::vector<AddrItem>{Item(L"203.0.113.11")};
    original[0].addr.b[15] = 0xBA;
    auto out = original;
    file.Write(WideBytes(U"noise 192.0.2.129/25\r\n2001:db8::1", 2, true, true));
    Require(AddressImport::LoadFile(file.Path(), out) == ERROR_SUCCESS, "LoadFile failed on wide text");
    SameValues(out, {Item(L"192.0.2.128", 25), Item(L"2001:db8::1")});
    const HANDLE locked = CreateFileW(file.Path().c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
    Require(locked != INVALID_HANDLE_VALUE, "cannot lock test input");
    out = original;
    const DWORD error = AddressImport::LoadFile(file.Path(), out);
    CloseHandle(locked);
    Require(error == ERROR_SHARING_VIOLATION, "LoadFile lost the file I/O error");
    SameValues(out, original);
    file.Write({});
    Require(AddressImport::LoadFile(file.Path(), out) == ERROR_SUCCESS && out.empty(), "empty file import failed");
    Require(DeleteFileW(file.Path().c_str()) != FALSE, "cannot remove test input");
    out = original;
    Require(AddressImport::LoadFile(file.Path(), out) == ERROR_FILE_NOT_FOUND, "missing file returned an incorrect error");
    SameValues(out, original);
}

inline void TestStress() {
    constexpr unsigned count = 48000;
    std::string bytes;
    bytes.reserve(static_cast<size_t>(count) * 32);
    for (unsigned i = 0; i < count; ++i)
        bytes += "10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256) + "\n";
    bytes += bytes;
    const auto start = std::chrono::steady_clock::now();
    const auto parsed = AddressImport::Parse(bytes);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    SameValues(parsed, {Item(L"10.0.0.0", 17), Item(L"10.0.128.0", 19), Item(L"10.0.160.0", 20),
        Item(L"10.0.176.0", 21), Item(L"10.0.184.0", 23), Item(L"10.0.186.0", 24), Item(L"10.0.187.0", 25)});
    // Соседние адреса сворачиваются в подсети без перебора всего адресного пространства.
    Require(elapsed < std::chrono::seconds(8), "large import regressed to quadratic aggregation");

    bytes.clear();
    for (unsigned i = count; i > 0; --i) {
        const unsigned value = (i - 1) * 2;
        const auto line = "10." + std::to_string(value >> 16) + "." + std::to_string((value >> 8) & 255) +
            "." + std::to_string(value & 255) + "\n";
        bytes += line + line;
    }
    const auto sparseStart = std::chrono::steady_clock::now();
    const auto sparse = AddressImport::Parse(bytes);
    Require(sparse.size() == count, "sparse import lost addresses, bridged gaps or retained duplicates");
    for (unsigned i = 0; i < count; ++i) {
        const unsigned value = i * 2;
        Require(sparse[i].prefix == -1 && sparse[i].addr.family == AF_INET && sparse[i].addr.b[0] == 10 &&
            sparse[i].addr.b[1] == (value >> 16) && sparse[i].addr.b[2] == ((value >> 8) & 255) &&
            sparse[i].addr.b[3] == (value & 255), "sparse import changed addresses or sorting");
    }
    Require(std::chrono::steady_clock::now() - sparseStart < std::chrono::seconds(8),
            "sparse import regressed to quadratic aggregation");
}

}

inline void Run() {
    Detail::TestAggregation();
    Detail::TestAggregationCoverage();
    Detail::TestExpressions();
    Detail::TestRejectedExpressions();
    Detail::TestRanges();
    Detail::TestEncodings();
    Detail::TestExistingDeduplication();
    Detail::TestLoadFile();
    Detail::TestStress();
}

}
