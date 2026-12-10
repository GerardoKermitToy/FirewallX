#include "MacroAddr.h"
#include "StringRes.h"
#include "network_interface_watcher.h"

#include <algorithm>
#include <array>
#include <mutex>
#include <utility>
#include <vector>

namespace {

// Смысл макросов задан здесь и нигде больше:
//   LOCAL_NETWORK      — подсети, к которым подключён компьютер (адрес + префикс
//                        интерфейса), то есть любой сосед по этим сетям;
//   MY_COMPUTER        — адреса самого компьютера, включая петлевые;
//   ALL_MY_ADDRESSES   — то же, но без петлевых: только адреса на интерфейсах;
//   BROADCAST_ADDRESSES— 255.255.255.255 и направленные широковещательные
//                        адреса каждой подсети IPv4;
//   MULTICAST_ADDRESSES— 224.0.0.0/4 и ff00::/8;
//   LOCAL_ADDRESSES    — private/ULA, CGNAT, loopback, link-local и site-local;
//   GLOBAL_ADDRESSES   — публичный unicast без специальных диапазонов IANA.
// Варианты _IPV4 и _IPV6 фильтруют исходный набор, а не опрашивают сеть отдельно.
constexpr AddrMacros::Def kDefs[] = {
    { AddrMacro::DnsServers, L"DNS_SERVERS", IDS_MACRO_DNS },
    { AddrMacro::DnsServersIpv4, L"DNS_SERVERS_IPV4", IDS_MACRO_DNS, AddrMacro::DnsServers, AF_INET },
    { AddrMacro::DnsServersIpv6, L"DNS_SERVERS_IPV6", IDS_MACRO_DNS, AddrMacro::DnsServers, AF_INET6 },
    { AddrMacro::LocalNetwork, L"LOCAL_NETWORK", IDS_MACRO_SUBNETS },
    { AddrMacro::LocalNetworkIpv4, L"LOCAL_NETWORK_IPV4", IDS_MACRO_SUBNETS, AddrMacro::LocalNetwork, AF_INET },
    { AddrMacro::LocalNetworkIpv6, L"LOCAL_NETWORK_IPV6", IDS_MACRO_SUBNETS, AddrMacro::LocalNetwork, AF_INET6 },
    { AddrMacro::WinsServers, L"WINS_SERVERS", IDS_MACRO_WINS },
    { AddrMacro::WinsServersIpv4, L"WINS_SERVERS_IPV4", IDS_MACRO_WINS, AddrMacro::WinsServers, AF_INET },
    { AddrMacro::WinsServersIpv6, L"WINS_SERVERS_IPV6", IDS_MACRO_WINS, AddrMacro::WinsServers, AF_INET6 },
    { AddrMacro::Gateways, L"GATEWAYS", IDS_MACRO_GATEWAYS },
    { AddrMacro::GatewaysIpv4, L"GATEWAYS_IPV4", IDS_MACRO_GATEWAYS, AddrMacro::Gateways, AF_INET },
    { AddrMacro::GatewaysIpv6, L"GATEWAYS_IPV6", IDS_MACRO_GATEWAYS, AddrMacro::Gateways, AF_INET6 },
    { AddrMacro::MyComputer, L"MY_COMPUTER", IDS_MACRO_LOCALHOST },
    { AddrMacro::MyComputerIpv4, L"MY_COMPUTER_IPV4", IDS_MACRO_LOCALHOST, AddrMacro::MyComputer, AF_INET },
    { AddrMacro::MyComputerIpv6, L"MY_COMPUTER_IPV6", IDS_MACRO_LOCALHOST, AddrMacro::MyComputer, AF_INET6 },
    { AddrMacro::AllMyAddresses, L"ALL_MY_ADDRESSES", IDS_MACRO_ALL_LOCAL },
    { AddrMacro::AllMyAddressesIpv4, L"ALL_MY_ADDRESSES_IPV4", IDS_MACRO_ALL_LOCAL, AddrMacro::AllMyAddresses, AF_INET },
    { AddrMacro::AllMyAddressesIpv6, L"ALL_MY_ADDRESSES_IPV6", IDS_MACRO_ALL_LOCAL, AddrMacro::AllMyAddresses, AF_INET6 },
    { AddrMacro::BroadcastAddresses, L"BROADCAST_ADDRESSES", IDS_MACRO_BROADCAST },
    { AddrMacro::BroadcastAddressesIpv4, L"BROADCAST_ADDRESSES_IPV4", IDS_MACRO_BROADCAST, AddrMacro::BroadcastAddresses, AF_INET },
    { AddrMacro::BroadcastAddressesIpv6, L"BROADCAST_ADDRESSES_IPV6", IDS_MACRO_BROADCAST, AddrMacro::BroadcastAddresses, AF_INET6 },
    { AddrMacro::MulticastAddresses, L"MULTICAST_ADDRESSES", IDS_MACRO_MULTICAST },
    { AddrMacro::MulticastAddressesIpv4, L"MULTICAST_ADDRESSES_IPV4", IDS_MACRO_MULTICAST, AddrMacro::MulticastAddresses, AF_INET },
    { AddrMacro::MulticastAddressesIpv6, L"MULTICAST_ADDRESSES_IPV6", IDS_MACRO_MULTICAST, AddrMacro::MulticastAddresses, AF_INET6 },
    { AddrMacro::LocalAddresses, L"LOCAL_ADDRESSES", IDS_MACRO_LOCAL_ADDRESSES, AddrMacro::None, AF_UNSPEC, IDS_MACRO_LOCAL_NAME },
    { AddrMacro::LocalAddressesIpv4, L"LOCAL_ADDRESSES_IPV4", IDS_MACRO_LOCAL_ADDRESSES, AddrMacro::LocalAddresses, AF_INET },
    { AddrMacro::LocalAddressesIpv6, L"LOCAL_ADDRESSES_IPV6", IDS_MACRO_LOCAL_ADDRESSES, AddrMacro::LocalAddresses, AF_INET6 },
    { AddrMacro::GlobalAddresses, L"GLOBAL_ADDRESSES", IDS_MACRO_GLOBAL_ADDRESSES, AddrMacro::None, AF_UNSPEC, IDS_MACRO_GLOBAL_NAME },
    { AddrMacro::GlobalAddressesIpv4, L"GLOBAL_ADDRESSES_IPV4", IDS_MACRO_GLOBAL_ADDRESSES, AddrMacro::GlobalAddresses, AF_INET },
    { AddrMacro::GlobalAddressesIpv6, L"GLOBAL_ADDRESSES_IPV6", IDS_MACRO_GLOBAL_ADDRESSES, AddrMacro::GlobalAddresses, AF_INET6 },
};
static_assert(std::size(kDefs) + 1 == static_cast<size_t>(AddrMacro::Count));

// Идентификатор макроса уже известен: линейный поиск определения не нужен.
constexpr auto kDefsById = [] {
    std::array<const AddrMacros::Def*, static_cast<size_t>(AddrMacro::Count)> result{};
    for (const auto& def : kDefs) result[static_cast<size_t>(def.id)] = &def;
    return result;
}();

struct MacroSet {
    std::vector<MacroEntry> values;
    std::vector<MacroEntry> index;
    bool indexDirty = false;

    void BuildIndex() {
        if (!indexDirty) return;
        index = values;
        for (auto& entry : index) {
            const int total = static_cast<int>(entry.addr.len()) * 8;
            entry.prefix = entry.prefix < 0 ? total : std::min(entry.prefix, total);
            ApplyPrefix(entry.addr, entry.prefix, false);
        }
        std::sort(index.begin(), index.end(), [](const MacroEntry& a, const MacroEntry& b) {
            const int order = a.addr.Cmp(b.addr);
            return order != 0 ? order < 0 : a.prefix < b.prefix;
        });

        // CIDR либо не пересекаются, либо вложены. Широкая сеть идёт первой;
        // покрытые ею записи убираем только из индекса, не из списка для UI.
        size_t kept = 0;
        for (const MacroEntry entry : index) {
            if (!kept || !IpMatchesPrefix(entry.addr, index[kept - 1].addr, index[kept - 1].prefix))
                index[kept++] = entry;
        }
        index.resize(kept);
        indexDirty = false;
    }

    bool Matches(const IpAddr& address) const {
        const auto after = std::upper_bound(index.begin(), index.end(), address,
            [](const IpAddr& ip, const MacroEntry& entry) { return ip.Cmp(entry.addr) < 0; });
        if (after == index.begin()) return false;
        // В индексе нет вложенных сетей: достаточно одного кандидата перед IP.
        const auto& candidate = *(after - 1);
        return IpMatchesPrefix(address, candidate.addr, candidate.prefix);
    }
};

// Только производные наборы для matcher. Системный опрос, сведения об интерфейсах
// и уведомления принадлежат watcher; отдельного опроса IP Helper здесь нет.
struct Snapshot {
    MacroSet byMacro[static_cast<size_t>(AddrMacro::Count)];
    uint64_t interfaceVersion = 0;
    uint64_t version = 0;
};

struct State {
    std::mutex mutex;
    Snapshot snapshot;
    ULONGLONG attemptTick = 0;
    bool attempted = false;
    bool stopping = false;
    net::NetworkInterfaceWatcher& watcher = net::SharedNetworkInterfaces();
};

State& Cache() {
    // Общий watcher обслуживает также группы правил интерфейсов.
    static State state;
    return state;
}

size_t Slot(AddrMacro m) { return static_cast<size_t>(m); }

void Add(MacroSet& set, const IpAddr& a, int prefix) {
    if (a.family != AF_INET && a.family != AF_INET6) return;
    for (const MacroEntry& e : set.values)
        if (e.prefix == prefix && e.addr == a) return;      // без дубликатов
    set.values.push_back(MacroEntry{ a, prefix });
    set.indexDirty = true;
}

bool SameValues(const MacroSet& a, const MacroSet& b) {
    if (a.values.size() != b.values.size()) return false;

    // IP Helper не обещает стабильный порядок адаптеров. Сравниваем наборы,
    // иначе одна перестановка вызвала бы ложную смену версии и FlushVerdicts.
    for (const MacroEntry& x : a.values) {
        bool found = false;
        for (const MacroEntry& y : b.values) {
            if (x.prefix == y.prefix && x.addr == y.addr) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

// Вычитание подсети даёт обычные CIDR, одинаковые для Matches и ValuesText.
// Флаг «всё, кроме...» только в matcher сделал бы подсказку диалога неверной.
void Exclude(MacroSet& set, const IpAddr& address, int prefix) {
    std::vector<MacroEntry> next;
    for (MacroEntry entry : set.values) {
        if (!IpMatchesPrefix(entry.addr, address, std::min(entry.prefix, prefix))) {
            next.push_back(entry);
            continue;
        }
        while (entry.prefix < prefix) {
            const int bit = entry.prefix++;
            MacroEntry sibling = entry;
            sibling.addr.b[bit / 8] ^= static_cast<uint8_t>(0x80u >> (bit % 8));
            if (IpMatchesPrefix(address, sibling.addr, entry.prefix))
                std::swap(entry.addr, sibling.addr);
            next.push_back(sibling);
        }
    }
    set.values = std::move(next);
    set.indexDirty = true;
}

void BuildAddressRanges(Snapshot& s) {
    struct Range { const wchar_t* address; int prefix; };
    // Эти диапазоны не зависят от подключённых адаптеров. Документационные,
    // тестовые и прочие резервные адреса не становятся от этого локальными.
    const Range localRanges[] = {
        {L"10.0.0.0", 8}, {L"100.64.0.0", 10}, {L"127.0.0.0", 8},
        {L"169.254.0.0", 16}, {L"172.16.0.0", 12}, {L"192.168.0.0", 16},
        {L"::1", 128}, {L"fc00::", 7}, {L"fe80::", 10}, {L"fec0::", 10},
    };
    auto& local = s.byMacro[Slot(AddrMacro::LocalAddresses)];
    for (const Range& range : localRanges) {
        IpAddr ip;
        if (ParseIpAddr(range.address, ip)) Add(local, ip, range.prefix);
    }

    auto& global = s.byMacro[Slot(AddrMacro::GlobalAddresses)];
    Add(global, IpAddr{}, 0);           // IPv4: вычитаем специальные диапазоны.
    IpAddr global6;
    global6.family = AF_INET6;
    global6.b[0] = 0x20;
    Add(global, global6, 3);            // IPv6 global unicast: 2000::/3.

    // IANA IPv4/IPv6 Special-Purpose Address Registry. Teredo и 6to4 имеют
    // неопределённую глобальную достижимость и не входят в публичный набор.
    // Весь 2001::/23 исключён; маршрутизируемые исключения возвращены ниже.
    const Range excluded[] = {
        {L"0.0.0.0", 8}, {L"10.0.0.0", 8}, {L"100.64.0.0", 10},
        {L"127.0.0.0", 8}, {L"169.254.0.0", 16}, {L"172.16.0.0", 12},
        {L"192.0.0.0", 24}, {L"192.0.2.0", 24}, {L"192.88.99.0", 24},
        {L"192.168.0.0", 16}, {L"198.18.0.0", 15}, {L"198.51.100.0", 24},
        {L"203.0.113.0", 24}, {L"224.0.0.0", 3},  // multicast и резерв 240/4
        {L"2001::", 23}, {L"2001:db8::", 32}, {L"2002::", 16}, {L"3fff::", 20},
    };
    for (const Range& range : excluded) {
        IpAddr ip;
        if (ParseIpAddr(range.address, ip)) Exclude(global, ip, range.prefix);
    }
    // ORCHIDv2 (2001:20::/28) и DET (2001:30::/28) — идентификаторы,
    // а не маршрутизируемые адреса, несмотря на Globally Reachable в IANA.
    const Range exceptions[] = {
        {L"192.0.0.9", 32}, {L"192.0.0.10", 32}, {L"64:ff9b::", 96},
        {L"2001:1::1", 128}, {L"2001:1::2", 128}, {L"2001:1::3", 128},
        {L"2001:3::", 32}, {L"2001:4:112::", 48},
    };
    for (const Range& range : exceptions) {
        IpAddr ip;
        if (ParseIpAddr(range.address, ip)) Add(global, ip, range.prefix);
    }
    std::sort(global.values.begin(), global.values.end(), [](const MacroEntry& a, const MacroEntry& b) {
        return a.addr.Cmp(b.addr) < 0;
    });
}

void BuildConstants(Snapshot& s) {
    BuildAddressRanges(s);
    // 255.255.255.255 — всегда широковещательный
    Add(s.byMacro[Slot(AddrMacro::BroadcastAddresses)],
        IpAddr::V4(0xFFFFFFFFu), -1);

    IpAddr mc4{};                    // 224.0.0.0/4
    mc4.family = AF_INET;
    mc4.b[0] = 224;
    Add(s.byMacro[Slot(AddrMacro::MulticastAddresses)], mc4, 4);

    IpAddr mc6{};                    // ff00::/8
    mc6.family = AF_INET6;
    mc6.b[0] = 0xFF;
    Add(s.byMacro[Slot(AddrMacro::MulticastAddresses)], mc6, 8);

    IpAddr lo4{};                    // 127.0.0.0/8 — вся петлевая сеть IPv4
    lo4.family = AF_INET;
    lo4.b[0] = 127;
    Add(s.byMacro[Slot(AddrMacro::MyComputer)], lo4, 8);

    IpAddr lo6{};                    // ::1
    lo6.family = AF_INET6;
    lo6.b[15] = 1;
    Add(s.byMacro[Slot(AddrMacro::MyComputer)], lo6, -1);
}

const Snapshot& Constants() {
    // Все постоянные наборы вычисляются один раз за время работы процесса.
    // Новый сетевой снимок получает готовые значения и дополняет их адресами сети.
    static const Snapshot values = [] {
        Snapshot s;
        BuildConstants(s);
        for (auto& set : s.byMacro) set.BuildIndex();
        return s;
    }();
    return values;
}

void BuildFromInterfaces(Snapshot& s, const net::NetworkInterfaceWatcher::Snapshot& source) {
    for (const auto& adapter : source.interfaces) {
        if (!adapter.up) continue;
        for (const auto& unicast : adapter.unicast) {
            const IpAddr& ip = unicast.address;
            Add(s.byMacro[Slot(AddrMacro::MyComputer)], ip, -1);
            if (!adapter.loopback)
                Add(s.byMacro[Slot(AddrMacro::AllMyAddresses)], ip, -1);

            const int prefix = unicast.prefix_length;
            const int total = static_cast<int>(ip.len()) * 8;
            if (adapter.loopback || prefix <= 0 || prefix > total) continue;

            IpAddr net = ip;
            ApplyPrefix(net, prefix, false);
            Add(s.byMacro[Slot(AddrMacro::LocalNetwork)], net, prefix);

            if (ip.family == AF_INET && prefix < 31) {
                IpAddr bcast = ip;
                ApplyPrefix(bcast, prefix, true);      // сеть, заполненная единицами
                Add(s.byMacro[Slot(AddrMacro::BroadcastAddresses)], bcast, -1);
            }
        }
        for (const IpAddr& ip : adapter.dns_servers)
            Add(s.byMacro[Slot(AddrMacro::DnsServers)], ip, -1);
        for (const IpAddr& ip : adapter.gateways)
            Add(s.byMacro[Slot(AddrMacro::Gateways)], ip, -1);
        for (const IpAddr& ip : adapter.wins_servers)
            Add(s.byMacro[Slot(AddrMacro::WinsServers)], ip, -1);
    }
}

const Snapshot& Current(State& state, bool refresh, bool recover = true) { // вызывается под state.mutex
    const ULONGLONG now = GetTickCount64();
    // Внешним кешам нужна только версия уже опубликованных значений. Аварийное
    // восстановление остаётся у разрешения макроса, когда matcher дошёл до него.
    if (recover && !state.stopping &&
        (!state.attempted || refresh || now - state.attemptTick >= AddrMacros::kCacheTtlMs)) {
        const bool running = state.watcher.IsRunning();
        if (!state.attempted || refresh || !running || state.watcher.LastError() != ERROR_SUCCESS) {
            if (running) {
                state.watcher.Refresh();
            } else if (!state.watcher.Start()) {
                // Недоступность уведомлений не должна лишать правила сетевых
                // адресов. Только в аварийном режиме остаётся прежний TTL-опрос.
                state.watcher.Refresh();
            }
        }
        state.attempted = true;
        state.attemptTick = now;
    }

    const auto source = state.watcher.GetSnapshot();
    if (state.snapshot.version &&
        (!source || state.snapshot.interfaceVersion == source->version)) [[likely]]
        return state.snapshot;

    Snapshot next = Constants();
    if (source) {
        BuildFromInterfaces(next, *source);
        next.interfaceVersion = source->version;
    }
    bool changed = !state.snapshot.version;
    for (size_t slot = 0; slot < std::size(next.byMacro); ++slot) {
        auto& set = next.byMacro[slot];
        const auto& previous = state.snapshot.byMacro[slot];
        if (SameValues(set, previous)) {
            // Смена DNS не требует заново индексировать адреса и подсети интерфейсов.
            if (set.indexDirty) {
                set.index = previous.index;
                set.indexDirty = false;
            }
        } else {
            changed = true;
            set.BuildIndex();
        }
    }
    next.version = changed ? state.snapshot.version + 1 : state.snapshot.version;
    state.snapshot = std::move(next);
    return state.snapshot;
}

} // namespace

namespace AddrMacros {

const Def* All(size_t& count) {
    count = std::size(kDefs);
    return kDefs;
}

const Def* Find(AddrMacro m) {
    const size_t slot = Slot(m);
    return slot < kDefsById.size() ? kDefsById[slot] : nullptr;
}

const wchar_t* Name(AddrMacro m) {
    const Def* d = Find(m);
    return d ? d->name : L"";
}

std::wstring DisplayName(AddrMacro m) {
    const Def* d = Find(m);
    if (!d) return {};
    if (d->source != AddrMacro::None) {
        const std::wstring base = DisplayName(d->source);
        return LoadStringResFmt(d->family == AF_INET ? IDS_MACRO_NAME_IPV4_FMT : IDS_MACRO_NAME_IPV6_FMT,
                                base.c_str());
    }
    return d->nameId ? LoadStringRes(d->nameId) : std::wstring(d->name);
}

std::wstring Description(AddrMacro m) {
    const Def* d = Find(m);
    if (!d) return {};
    const std::wstring text = LoadStringRes(d->descId);
    if (d->family == AF_INET)
        return LoadStringResFmt(IDS_MACRO_IPV4_ONLY_FMT, text.c_str());
    if (d->family == AF_INET6)
        return LoadStringResFmt(IDS_MACRO_IPV6_ONLY_FMT, text.c_str());
    return text;
}

AddrMacro Parse(const std::wstring& token) {
    if (token.empty()) return AddrMacro::None;
    const wchar_t* p = token.c_str();
    if (*p == L'@') ++p;
    for (const Def& d : kDefs)
        if (_wcsicmp(p, d.name) == 0) return d.id;
    return AddrMacro::None;
}

std::vector<MacroEntry> Resolve(AddrMacro m) {
    const Def* d = Find(m);
    if (!d) return {};
    State& state = Cache();
    std::lock_guard<std::mutex> lock(state.mutex);
    auto values = Current(state, false).byMacro[Slot(d->source == AddrMacro::None ? m : d->source)].values;
    if (d->family != AF_UNSPEC)
        std::erase_if(values, [d](const MacroEntry& e) { return e.addr.family != d->family; });
    return values;
}

bool Matches(AddrMacro m, const IpAddr& a) {
    const Def* d = Find(m);
    if (!d || (d->family != AF_UNSPEC && d->family != a.family)) return false;
    State& state = Cache();
    std::lock_guard<std::mutex> lock(state.mutex);
    const Snapshot& s = Current(state, false);
    return s.byMacro[Slot(d->source == AddrMacro::None ? m : d->source)].Matches(a);
}

std::wstring ValuesText(AddrMacro m, size_t maxItems) {
    const std::vector<MacroEntry> v = Resolve(m);
    if (v.empty()) return LoadStringRes(IDS_MACRO_NO_DATA);

    std::wstring s;
    size_t shown = 0;
    for (const MacroEntry& e : v) {
        if (shown >= maxItems) {
            s += LoadStringRes(IDS_MACRO_MORE_PREFIX) +
                 std::to_wstring(v.size() - shown);
            break;
        }
        if (!s.empty()) s += L"; ";
        s += IpToPlainString(e.addr);
        if (e.prefix >= 0) s += L"/" + std::to_wstring(e.prefix);
        ++shown;
    }
    return s;
}

uint64_t Version(bool refresh) {
    State& state = Cache();
    std::lock_guard<std::mutex> lock(state.mutex);
    return Current(state, refresh).version;
}

uint64_t CachedVersion() {
    State& state = Cache();
    std::lock_guard<std::mutex> lock(state.mutex);
    return Current(state, false, false).version;
}

void Invalidate() {
    State& state = Cache();
    std::lock_guard<std::mutex> lock(state.mutex);
    if (state.watcher.IsRunning()) state.watcher.RequestRefresh();
    else state.attempted = false;
}

void Shutdown() {
    State& state = Cache();
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.stopping = true;
    }
    // Callback RuleStore может читать макроадреса. Не удерживаем его mutex
    // при join и не разрешаем Current заново запускать останавливаемый watcher.
    state.watcher.Stop();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.attempted = false;
    state.stopping = false;
}

} // namespace AddrMacros
