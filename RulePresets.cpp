#include "RulePresets.h"
#include "RuleTemplate.h"
#include <shlobj.h>
#include "RuleDialogs.h"
#include "StringRes.h"
#include "SystemInfo.h"
#include "pipe_support.h"

#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <span>
#include <utility>

#ifdef FIREWALLX_TEST_VERDICTS
#include "tests/preset_catalog_probe.h"
#endif

namespace RulePresets {
namespace {

namespace Data {

enum class Host { App, Service, AppService, SystemServiceGroup, ServiceFallback, Kernel, PostAppPidZero };

struct NetworkRule {
    std::wstring_view name;
    const Rule* rule = nullptr;
    bool bindServices = false;
};

struct Preset {
    std::wstring_view id, executables, services, nameFormat, serviceNameFormat, serviceTitleFormat;
    std::vector<NetworkRule> rules;
    Host host = Host::App;
    uint32_t order = UINT32_MAX;
    bool generate = true;
    bool autoWithoutSignature = false;
    bool requireServiceDll = false;
    std::map<std::wstring_view, std::wstring_view, std::less<>> strings;
};

struct Catalog {
    // Строки выбранного языка принадлежат каталогу, а шаблоны лишь ссылаются
    // на них. Узлы set и сами Rule не перемещаются при добавлении новых данных.
    std::set<std::wstring, std::less<>> texts;
    std::vector<std::unique_ptr<const Rule>> rules;
    std::vector<Preset> presets;
    std::vector<SearchLocation> locations;
    std::wstring excludedFromGeneration;

    std::wstring_view Intern(std::wstring text) {
        if (text.empty()) return {};
        return *texts.insert(std::move(text)).first;
    }
};

} // namespace Data

// Каталог публикуется целиком. Открытые Ask и фоновая генерация не зависят
// от повторной загрузки перед новым запуском транспорта.
std::atomic<std::shared_ptr<const Data::Catalog>> catalog{std::make_shared<const Data::Catalog>()};
std::mutex loadMutex;

std::wstring_view Trim(std::wstring_view value) {
    const size_t first = value.find_first_not_of(L" \t\r\n");
    if (first == std::wstring_view::npos) return {};
    const size_t last = value.find_last_not_of(L" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::wstring Lower(std::wstring_view value) {
    std::wstring result(value);
    for (wchar_t& c : result) if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
    return result;
}

bool Number(std::wstring_view text, uint32_t maximum, uint32_t& result, unsigned base = 10) {
    if (text.empty()) return false;
    uint32_t value = 0;
    for (wchar_t c : text) {
        const unsigned digit = c >= L'0' && c <= L'9' ? c - L'0' :
            c >= L'a' && c <= L'f' ? c - L'a' + 10 : c >= L'A' && c <= L'F' ? c - L'A' + 10 : base;
        if (digit >= base || digit > maximum || value > (maximum - digit) / base) return false;
        value = value * base + digit;
    }
    result = value;
    return true;
}

using Fields = std::map<std::wstring, std::wstring, std::less<>>;
using Ini = std::map<std::wstring, Fields>;
using NetworkCache = std::map<std::pair<RuleScope, Fields>, const Rule*>;

std::wstring Take(Fields& fields, const wchar_t* key) {
    auto node = fields.extract(key);
    return node.empty() ? std::wstring() : std::move(node.mapped());
}

bool Boolean(Fields& fields, const wchar_t* key, bool& result) {
    const auto found = fields.find(key);
    if (found == fields.end()) return true;
    const std::wstring value = Take(fields, key);
    if (value != L"0" && value != L"1") return false;
    result = value == L"1";
    return true;
}

DWORD ReadIni(const std::wstring& path, Ini& ini, std::string* original = nullptr) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    LARGE_INTEGER size{};
    DWORD error = ERROR_SUCCESS;
    if (!GetFileSizeEx(file, &size)) error = GetLastError();
    else if (size.QuadPart > 16 * 1024 * 1024) error = ERROR_FILE_TOO_LARGE;
    std::string bytes;
    if (error == ERROR_SUCCESS) {
        bytes.resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr)) error = GetLastError();
        else if (read != bytes.size()) error = ERROR_HANDLE_EOF;
    }
    CloseHandle(file);
    if (error != ERROR_SUCCESS) return error;
    std::wstring text;
    if (bytes.starts_with("\xff\xfe") || bytes.starts_with("\xfe\xff")) {
        if (bytes.size() % 2) return ERROR_NO_UNICODE_TRANSLATION;
        text.resize((bytes.size() - 2) / 2);
        const bool little = bytes[0] == '\xff';
        for (size_t i = 0; i < text.size(); ++i) {
            const auto a = static_cast<unsigned char>(bytes[2 + 2 * i]);
            const auto b = static_cast<unsigned char>(bytes[3 + 2 * i]);
            text[i] = static_cast<wchar_t>(little ? a | (b << 8) : (a << 8) | b);
        }
    } else {
        std::string_view utf8(bytes);
        if (utf8.starts_with("\xef\xbb\xbf")) utf8.remove_prefix(3);
        if (!utf8.empty()) {
            const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            if (!length) return ERROR_NO_UNICODE_TRANSLATION;
            text.resize(static_cast<size_t>(length));
            if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                    static_cast<int>(utf8.size()), text.data(), length)) return ERROR_NO_UNICODE_TRANSLATION;
        }
    }
    if (text.find(L'\0') != std::wstring::npos) return ERROR_BAD_FORMAT;
    Fields* fields = nullptr;
    std::wstring_view rest(text);
    while (!rest.empty()) {
        const size_t newline = rest.find(L'\n');
        const std::wstring_view line = Trim(rest.substr(0, newline));
        if (newline == std::wstring_view::npos) rest = {};
        else rest.remove_prefix(newline + 1);
        if (line.empty() || line.front() == L';' || line.front() == L'#') continue;
        if (line.front() == L'[') {
            if (line.size() < 3 || line.back() != L']') return ERROR_BAD_FORMAT;
            auto [section, inserted] = ini.emplace(Lower(Trim(line.substr(1, line.size() - 2))), Fields{});
            if (!inserted || section->first.empty()) return ERROR_BAD_FORMAT;
            fields = &section->second;
        } else {
            const size_t equal = line.find(L'=');
            if (!fields || equal == std::wstring_view::npos) return ERROR_BAD_FORMAT;
            const std::wstring key = Lower(Trim(line.substr(0, equal)));
            if (key.empty() || !fields->emplace(key, Trim(line.substr(equal + 1))).second) return ERROR_BAD_FORMAT;
        }
    }
    if (original) *original = std::move(bytes);
    return ERROR_SUCCESS;
}

std::wstring_view Text(const Data::Preset& data, std::wstring_view key) {
    const auto found = data.strings.find(key);
    return found == data.strings.end() ? std::wstring_view() : found->second;
}

std::wstring Format(const Data::Preset& data, std::wstring_view key,
                    std::initializer_list<std::wstring_view> arguments) {
    const std::wstring_view text = Text(data, key);
    std::wstring result;
    auto argument = arguments.begin();
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == L'%' && i + 1 < text.size()) {
            if (text[i + 1] == L's' && argument != arguments.end()) {
                result.append(*argument++);
                ++i;
                continue;
            }
            if (text[i + 1] == L'%') ++i;
        }
        result += text[i];
    }
    return result;
}

bool Addresses(std::wstring_view text, std::vector<AddrItem>& items) {
    while (!text.empty()) {
        const size_t end = text.find(L';');
        const std::wstring token(Trim(text.substr(0, end)));
        AddrItem item;
        if (token.empty()) return false;
        if (token.front() == L'@') {
            item.macro = AddrMacros::Parse(token);
            if (!item.isMacro() && !AddrItem::ParseGeoToken(token, item)) return false;
        } else {
            const size_t slash = token.find(L'/');
            if (!ParseIpAddr(token.substr(0, slash), item.addr)) return false;
            if (slash != std::wstring::npos) {
                uint32_t prefix = 0;
                if (!Number(std::wstring_view(token).substr(slash + 1),
                        static_cast<uint32_t>(item.addr.len()) * 8, prefix)) return false;
                item.prefix = static_cast<int>(prefix);
                ApplyPrefix(item.addr, item.prefix, false);
            }
        }
        items.push_back(item);
        if (end == std::wstring_view::npos) break;
        text.remove_prefix(end + 1);
        if (text.empty()) return false;
    }
    return true;
}

std::vector<ServiceItem> BuildServiceGroup(std::wstring_view names,
                                         std::span<const ServiceEntry> hosted);

bool ParseNetwork(Fields fields, Data::NetworkRule& network, Data::Catalog& data,
                  NetworkCache& networks, const Data::Preset& preset) {
    network.name = data.Intern(Lower(Take(fields, L"name")));
    const RuleScope scope = preset.host == Data::Host::PostAppPidZero ? RuleScope::PostApp : RuleScope::App;
    network.bindServices = (preset.host == Data::Host::Service || preset.host == Data::Host::AppService ||
        preset.host == Data::Host::SystemServiceGroup) && !fields.contains(L"services");
    if (network.bindServices) fields.emplace(L"services", L"");
    const auto existing = networks.find({scope, fields});
    if (existing != networks.end()) {
        network.rule = existing->second;
        return !network.name.empty() || network.rule->autoName;
    }
    // Индекс исходных условий нужен только при загрузке и не входит в каталог.
    Fields definition = fields;
    Rule rule;
    rule.scope = scope;
    rule.autoName = false;
    if (!Boolean(fields, L"autoname", rule.autoName) ||
        !Boolean(fields, L"enabled", rule.enabled) ||
        (network.name.empty() && !rule.autoName)) return false;
    const std::wstring priority = Take(fields, L"priority");
    uint32_t rank = 0;
    if (!priority.empty() && !Number(priority, INT_MAX, rank)) return false;
    rule.priority = static_cast<int>(rank);
    const std::wstring protocol = Lower(Take(fields, L"protocol"));
    uint8_t number = 0;
    if (protocol != L"any" && !ParseProtoToken(protocol, number)) return false;
    rule.SetProto(ProtoFromNumber(number), protocol != L"any");
    const std::wstring direction = Lower(Take(fields, L"direction"));
    if (direction == L"out") rule.dir = Dir::Out;
    else if (direction == L"in") rule.dir = Dir::In;
    else if (direction == L"any") rule.dir = Dir::Unknown;
    else return false;
    if (rule.dir != Dir::Unknown) rule.conds |= CondDirection;
    const std::wstring action = Lower(Take(fields, L"action"));
    if (action == L"allow") rule.action = RuleAction::Allow;
    else if (action == L"block") rule.action = RuleAction::Block;
    else if (action == L"drop") rule.action = RuleAction::Drop;
    else return false;
    std::wstring error;
    if (!RuleDialogs::ParsePortList(Take(fields, L"remoteports"), rule.remotePorts, error) ||
        !RuleDialogs::ParsePortList(Take(fields, L"localports"), rule.localPorts, error) ||
        !RuleDialogs::ParseIcmpTypeList(Take(fields, L"icmptypes"), rule.icmpTypes, error) ||
        !Addresses(Take(fields, L"remoteaddresses"), rule.remoteAddrs) ||
        !Addresses(Take(fields, L"localaddresses"), rule.localAddrs)) return false;
    if (!rule.remotePorts.empty()) rule.conds |= CondRemotePort;
    if (!rule.localPorts.empty()) rule.conds |= CondLocalPort;
    if (!rule.icmpTypes.empty()) rule.conds |= CondIcmpType;
    if (!rule.remoteAddrs.empty()) rule.conds |= CondRemoteAddr;
    if (!rule.localAddrs.empty()) rule.conds |= CondLocalAddr;
    if (fields.contains(L"services")) {
        const std::wstring services = Take(fields, L"services");
        rule.services = BuildServiceGroup(services, {});
        if (!services.empty() && rule.services.empty()) return false;
        rule.conds |= CondService;
    }
    rule.interfaceName = Take(fields, L"interface");
    if (!rule.interfaceName.empty()) rule.conds |= CondInterface;
    const std::wstring flags = Take(fields, L"conditionflags");
    if (!flags.empty()) {
        if (!Number(flags, UINT32_MAX, rule.conditionFlags)) return false;
        if (rule.conditionFlags) rule.conds |= CondWfpFlags;
    }
    if (rule.isPostApp()) rule.conds |= CondPidZero;
    // Явная маска позволяет хранить выключенные условия, как в редакторе правил.
    if (fields.contains(L"conditions")) {
        constexpr uint32_t supported = CondDirection | CondRemoteAddr | CondRemotePort |
            CondLocalAddr | CondLocalPort | CondIcmpType | CondProto | CondService |
            CondPidZero | CondInterface | CondWfpFlags;
        if (!Number(Take(fields, L"conditions"), supported, rule.conds)) return false;
    }
    if (rule.isPostApp()) rule.conds |= CondPidZero;
    // Ни одно включённое условие не должно исчезать при нормализации.
    if ((rule.protoFixed() && protocol == L"any") ||
        ((rule.conds & (CondRemotePort | CondLocalPort)) && !rule.hasPorts()) ||
        ((rule.conds & CondIcmpType) && !rule.isIcmp()) ||
        ((rule.conds & CondDirection) && rule.dir == Dir::Unknown) ||
        ((rule.conds & CondPidZero) && !rule.isPostApp()) ||
        ((rule.conds & CondInterface) && rule.interfaceName.empty())) return false;
    NormalizeRuleConds(rule);
    if (!fields.empty()) return false;
    data.rules.push_back(std::make_unique<const Rule>(std::move(rule)));
    network.rule = data.rules.back().get();
    networks.emplace(std::pair{scope, std::move(definition)}, network.rule);
    return true;
}

bool Listed(std::wstring_view list, std::wstring_view value);

bool ExecutableNames(std::wstring_view names) {
    while (!names.empty()) {
        const size_t end = names.find(L';');
        const auto name = Trim(names.substr(0, end));
        if (name.empty() || name == L"." || name == L".." || name.back() == L'.' ||
            name.find_first_of(L"\\/:*?\"<>|") != std::wstring_view::npos ||
            std::any_of(name.begin(), name.end(), [](wchar_t c) { return c < L' '; })) return false;
        if (end == std::wstring_view::npos) return true;
        names.remove_prefix(end + 1);
    }
    return false;
}

bool ParseFile(Ini ini, Data::Catalog& data, NetworkCache& networks, WORD selectedLanguage) {
    Data::Preset preset;
    std::map<WORD, Fields> localized;
    for (auto section = ini.begin(); section != ini.end();) {
        if (section->first.starts_with(L"strings.")) {
            uint32_t language = 0;
            if (!Number(std::wstring_view(section->first).substr(8), UINT16_MAX, language, 16) || !language) return false;
            auto& strings = localized[static_cast<WORD>(language)];
            strings.merge(section->second);
            if (!section->second.empty()) return false;
            section = ini.erase(section);
        } else ++section;
    }
    std::vector<SearchLocation> locations;
    auto discovery = ini.extract(L"discovery");
    if (!discovery.empty()) {
        uint32_t drives = SearchSystemDrive;
        Fields& search = discovery.mapped();
        if (search.contains(L"drives")) {
            drives = 0;
            const std::wstring value = Lower(Take(search, L"drives"));
            std::wstring_view rest(value);
            while (!rest.empty()) {
                const size_t end = rest.find(L';');
                const auto drive = Trim(rest.substr(0, end));
                if (drive == L"system") drives |= SearchSystemDrive;
                else if (drive == L"fixed") drives |= SearchFixedDrives;
                else if (drive.size() == 2 && drive[0] >= L'a' && drive[0] <= L'z' && drive[1] == L':')
                    drives |= 1u << (drive[0] - L'a');
                else return false;
                if (end == std::wstring_view::npos) break;
                rest.remove_prefix(end + 1);
                if (rest.empty()) return false;
            }
            if (!drives) return false;
        }
        for (const auto& [key, patterns] : search) {
            SearchRoot root;
            if (key == L"programfiles") root = SearchRoot::ProgramFiles;
            else if (key == L"commonprogramfiles") root = SearchRoot::CommonProgramFiles;
            else if (key == L"localappdata") root = SearchRoot::LocalAppData;
            else if (key == L"roamingappdata") root = SearchRoot::RoamingAppData;
            else if (key == L"programdata") root = SearchRoot::ProgramData;
            else if (key == L"windows") root = SearchRoot::Windows;
            else if (key == L"userprofile") root = SearchRoot::UserProfile;
            else if (key == L"public") root = SearchRoot::Public;
            else if (key == L"desktop") root = SearchRoot::Desktop;
            else if (key == L"documents") root = SearchRoot::Documents;
            else if (key == L"downloads") root = SearchRoot::Downloads;
            else if (key == L"driveroot") root = SearchRoot::DriveRoot;
            else return false;
            std::wstring_view rest(patterns);
            while (!rest.empty()) {
                const size_t end = rest.find(L';');
                std::wstring pattern(Trim(rest.substr(0, end)));
                std::replace(pattern.begin(), pattern.end(), L'/', L'\\');
                if (pattern.empty() || pattern.front() == L'\\' ||
                    pattern.find_first_of(L":<>\"|") != std::wstring::npos ||
                    std::any_of(pattern.begin(), pattern.end(), [](wchar_t c) { return c < L' '; })) return false;
                // Поиск ограничен выбранным корнем; имена с нормализацией в . или .. запрещены.
                std::wstring_view part(pattern);
                while (!part.empty()) {
                    const size_t slash = part.find(L'\\');
                    const auto component = part.substr(0, slash);
                    if (component.empty() || component.back() == L'.' || component.back() == L' ') return false;
                    if (slash == std::wstring_view::npos) break;
                    part.remove_prefix(slash + 1);
                    if (part.empty()) return false;
                }
                locations.push_back({root, std::move(pattern), drives});
                if (end == std::wstring_view::npos) break;
                rest.remove_prefix(end + 1);
                if (rest.empty()) return false;
            }
        }
    }
    auto definition = ini.extract(L"template");
    if (definition.empty()) return false;
    Fields& fields = definition.mapped();
    preset.id = data.Intern(Lower(Take(fields, L"id")));
    preset.nameFormat = data.Intern(Lower(Take(fields, L"nameformat")));
    std::wstring serviceNameFormat = Lower(Take(fields, L"servicenameformat"));
    std::wstring serviceTitleFormat = Lower(Take(fields, L"servicetitleformat"));
    preset.executables = data.Intern(Take(fields, L"executables"));
    preset.services = data.Intern(Take(fields, L"services"));
    const std::wstring excluded = Take(fields, L"excludefromgeneration");
    const std::wstring host = Lower(Take(fields, L"host"));
    if (host == L"app") preset.host = Data::Host::App;
    else if (host == L"service") preset.host = Data::Host::Service;
    else if (host == L"app_service") preset.host = Data::Host::AppService;
    else if (host == L"system_service_group") preset.host = Data::Host::SystemServiceGroup;
    else if (host == L"service_fallback") preset.host = Data::Host::ServiceFallback;
    else if (host == L"kernel") preset.host = Data::Host::Kernel;
    else if (host == L"postapp_pid_zero") preset.host = Data::Host::PostAppPidZero;
    else return false;
    const std::wstring order = Take(fields, L"order");
    if ((!order.empty() && !Number(order, UINT32_MAX, preset.order)) ||
        !Boolean(fields, L"generate", preset.generate) ||
        !Boolean(fields, L"autowithoutsignature", preset.autoWithoutSignature) ||
        !Boolean(fields, L"requireservicedll", preset.requireServiceDll)) return false;
    if (preset.id.empty() || (preset.executables.empty() ? preset.host != Data::Host::PostAppPidZero
                                                       : !ExecutableNames(preset.executables))) return false;
    const bool serviceHost = preset.host == Data::Host::Service || preset.host == Data::Host::AppService ||
        preset.host == Data::Host::SystemServiceGroup;
    if ((preset.requireServiceDll && !serviceHost) || serviceHost != !preset.services.empty() ||
        (!preset.services.empty() && BuildServiceGroup(preset.services, {}).empty())) return false;
    uint32_t count = 0;
    if (!Number(Take(fields, L"rules"), 4096, count) || !count || !fields.empty() || ini.size() != count) return false;
    preset.rules.reserve(count);
    for (uint32_t i = 1; i <= count; ++i) {
        auto rule = ini.extract(L"rule." + std::to_wstring(i));
        Data::NetworkRule network;
        if (rule.empty() || !ParseNetwork(std::move(rule.mapped()), network, data, networks, preset)) return false;
        preset.rules.push_back(std::move(network));
    }
    std::stable_sort(preset.rules.begin(), preset.rules.end(), [](const auto& a, const auto& b) {
        return a.rule->priority < b.rule->priority;
    });
    const bool service = preset.host == Data::Host::Service || preset.host == Data::Host::AppService;
    if (service) {
        preset.serviceNameFormat = data.Intern(std::move(serviceNameFormat));
        preset.serviceTitleFormat = data.Intern(std::move(serviceTitleFormat));
    }
    std::vector<std::wstring_view> keys{preset.id};
    if (service) keys.push_back(preset.serviceTitleFormat);
    for (const auto& rule : preset.rules) {
        if (rule.rule->autoName) continue;
        keys.push_back(rule.name);
        const auto format = service ? preset.serviceNameFormat : preset.nameFormat;
        if (!format.empty()) keys.push_back(format);
    }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    for (const auto key : keys) {
        const auto get = [&](WORD id) -> std::wstring* {
            const auto strings = localized.find(id);
            if (strings == localized.end()) return nullptr;
            const auto text = strings->second.find(key);
            return text == strings->second.end() || text->second.empty() ? nullptr : &text->second;
        };
        std::wstring* text = get(selectedLanguage);
        if (!text) text = get(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US));
        if (!text) {
            for (auto& [id, strings] : localized) {
                const auto found = strings.find(key);
                if (found != strings.end() && !found->second.empty()) {
                    text = &found->second;
                    break;
                }
            }
        }
        if (!text) return false;
        preset.strings.emplace(key, data.Intern(std::move(*text)));
    }
    // Остальные языки, неиспользуемые подписи и таблицы парсера здесь уничтожаются.
    // Пути поиска одинаковы у вариантов шаблона; достаточно одного общего списка.
    if (preset.generate) {
        for (auto& location : locations) {
            const auto existing = std::find_if(data.locations.begin(), data.locations.end(), [&](const auto& item) {
                return item.root == location.root && EqualNoCase(item.pattern, location.pattern);
            });
            if (existing == data.locations.end()) data.locations.push_back(std::move(location));
            else existing->drives |= location.drives;
        }
    }
    std::wstring_view names(excluded);
    while (!names.empty()) {
        const size_t end = names.find(L';');
        const auto name = Trim(names.substr(0, end));
        if (!name.empty() && !Listed(data.excludedFromGeneration, name)) {
            if (!data.excludedFromGeneration.empty()) data.excludedFromGeneration += L';';
            data.excludedFromGeneration += name;
        }
        if (end == std::wstring_view::npos) break;
        names.remove_prefix(end + 1);
    }
    data.presets.push_back(std::move(preset));
    return true;
}


bool Listed(std::wstring_view list, std::wstring_view value) {
    while (!list.empty()) {
        const size_t end = list.find(L';');
        if (EqualNoCase(Trim(list.substr(0, end)), value)) return true;
        if (end == std::wstring_view::npos) break;
        list.remove_prefix(end + 1);
    }
    return false;
}

std::wstring_view ListedService(std::wstring_view list, std::wstring_view value) {
    while (!list.empty()) {
        const size_t end = list.find(L';');
        const std::wstring_view pattern = Trim(list.substr(0, end));
        if (ServiceNameMatches(pattern, value)) return pattern;
        if (end == std::wstring_view::npos) break;
        list.remove_prefix(end + 1);
    }
    return {};
}

std::wstring_view FileName(std::wstring_view path) {
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring_view::npos ? path : path.substr(slash + 1);
}

std::vector<ServiceItem> BuildServiceGroup(std::wstring_view names,
                                           std::span<const ServiceEntry> hosted) {
    std::vector<ServiceItem> result;
    while (!names.empty()) {
        const size_t end = names.find(L';');
        const std::wstring_view name = Trim(names.substr(0, end));
        if (name.empty() || name.size() > 255 || name.find_first_of(L"\\/") != std::wstring_view::npos)
            return {};
        ServiceItem item;
        item.name = name;
        const auto found = std::find_if(hosted.begin(), hosted.end(),
            [&](const ServiceEntry& entry) { return EqualNoCase(entry.name, name); });
        if (found != hosted.end()) item.display = found->display;
        if (std::none_of(result.begin(), result.end(), [&](const ServiceItem& existing) {
            return ServiceInfo::SameName(existing.name, item.name);
        })) result.push_back(std::move(item));
        if (end == std::wstring_view::npos) break;
        names.remove_prefix(end + 1);
        if (names.empty()) return {};
    }
    return result;
}

Rule BuildRule(const AskRequest& request, const Data::Preset& preset,
               const Data::NetworkRule& network, const ServiceItem* service,
               std::span<const ServiceItem> serviceGroup) {
    Rule rule = *network.rule;
    if (rule.isPostApp()) {
        rule.appName = LoadStringRes(IDS_RULE_POSTAPP_APP);
    } else {
        rule.appPath = request.appPath;
        rule.appName = request.appName;
    }
    const std::wstring_view title = Text(preset, preset.id);
    const std::wstring_view name = Text(preset, network.name);
    if (!rule.autoName) {
        const auto format = service ? preset.serviceNameFormat : preset.nameFormat;
        rule.name = format.empty() ? std::wstring(name) : service
            ? Format(preset, format, {title, service->name, name})
            : Format(preset, format, {title, name});
    }
    if (network.bindServices) {
        if (service) rule.services.push_back(ServiceItem{ service->name, service->display });
        else rule.services.assign(serviceGroup.begin(), serviceGroup.end());
    }
    NormalizeRuleConds(rule);
    rule.SyncName();
    return rule;
}

void AppendRules(std::vector<Rule>& result, const AskRequest& request,
                 const Data::Preset& preset, const ServiceItem* service,
                 std::span<const ServiceItem> group) {
    for (const Data::NetworkRule& network : preset.rules)
        result.push_back(BuildRule(request, preset, network, service, group));
}

template <class T>
void SortUnique(std::vector<T>& values) {
    std::sort(values.begin(), values.end());
    values.erase(std::unique(values.begin(), values.end()), values.end());
}

std::vector<std::wstring> AddressKeys(const std::vector<AddrItem>& addresses) {
    std::vector<std::wstring> keys;
    for (AddrItem item : addresses) {
        if (!item.isMacro()) {
            if (item.prefix < 0) item.prefix = static_cast<int>(item.addr.len()) * 8;
            ApplyPrefix(item.addr, item.prefix, false);
        }
        keys.push_back(item.Token());
    }
    SortUnique(keys);
    return keys;
}

using PortRanges = std::vector<std::pair<uint16_t, uint16_t>>;
PortRanges PortKeys(const std::vector<PortItem>& ports) {
    PortRanges sorted;
    for (const PortItem& port : ports) sorted.emplace_back(port.from, port.to);
    std::sort(sorted.begin(), sorted.end());
    PortRanges merged;
    for (const auto& range : sorted) {
        if (!merged.empty() && static_cast<unsigned>(range.first) <=
                               static_cast<unsigned>(merged.back().second) + 1) {
            merged.back().second = std::max(merged.back().second, range.second);
        } else {
            merged.push_back(range);
        }
    }
    return merged;
}

std::vector<std::wstring> ServiceKeys(const std::vector<ServiceItem>& services) {
    std::vector<std::wstring> keys;
    for (const ServiceItem& service : services) keys.push_back(FoldCaseCopy(service.name));
    SortUnique(keys);
    return keys;
}

std::vector<std::pair<uint8_t, int>> IcmpKeys(const std::vector<IcmpTypeItem>& types) {
    std::vector<std::pair<uint8_t, int>> keys;
    for (const IcmpTypeItem& type : types) {
        // Любой код типа поглощает более узкие записи того же типа.
        if (type.code >= 0 && std::any_of(types.begin(), types.end(),
            [&](const IcmpTypeItem& item) { return item.type == type.type && item.code < 0; }))
            continue;
        keys.emplace_back(type.type, type.code < 0 ? -1 : type.code);
    }
    SortUnique(keys);
    return keys;
}

uint32_t MeaningfulConds(const Rule& rule) {
    uint32_t conds = EffectiveRuleConds(rule);
    if (rule.remoteAddrs.empty()) conds &= ~CondRemoteAddr;
    if (rule.localAddrs.empty()) conds &= ~CondLocalAddr;
    if (rule.remotePorts.empty()) conds &= ~CondRemotePort;
    if (rule.localPorts.empty()) conds &= ~CondLocalPort;
    if (rule.icmpTypes.empty()) conds &= ~CondIcmpType;
    // Пустой CondService означает «любой процесс со службой», а не wildcard.
    return conds;
}

bool SameRule(const Rule& a, const Rule& b) {
    if (a.scope != b.scope || a.action != b.action || !EqualNoCase(a.appPath, b.appPath))
        return false;
    const uint32_t conds = MeaningfulConds(a);
    if (conds != MeaningfulConds(b)) return false;
    if ((conds & CondProto) && a.proto != b.proto) return false;
    if ((conds & CondDirection) && a.dir != b.dir) return false;
    if ((conds & CondWfpFlags) && a.conditionFlags != b.conditionFlags) return false;
    if ((conds & CondInterface) && a.interfaceName != b.interfaceName) return false;
    if ((conds & CondRemotePort) && PortKeys(a.remotePorts) != PortKeys(b.remotePorts))
        return false;
    if ((conds & CondLocalPort) && PortKeys(a.localPorts) != PortKeys(b.localPorts))
        return false;
    if ((conds & CondRemoteAddr) && AddressKeys(a.remoteAddrs) != AddressKeys(b.remoteAddrs))
        return false;
    if ((conds & CondLocalAddr) && AddressKeys(a.localAddrs) != AddressKeys(b.localAddrs))
        return false;
    if ((conds & CondIcmpType) && IcmpKeys(a.icmpTypes) != IcmpKeys(b.icmpTypes))
        return false;
    if ((conds & CondService) && ServiceKeys(a.services) != ServiceKeys(b.services))
        return false;
    return true;
}

bool PortRangesCover(const std::vector<PortItem>& wider, const std::vector<PortItem>& narrower) {
    const PortRanges outer = PortKeys(wider);
    const PortRanges inner = PortKeys(narrower);
    return std::all_of(inner.begin(), inner.end(), [&](const auto& range) {
        return std::any_of(outer.begin(), outer.end(), [&](const auto& candidate) {
            return candidate.first <= range.first && candidate.second >= range.second;
        });
    });
}

bool RuleCovers(const Rule& wider, const Rule& narrower) {
    const uint32_t conds = MeaningfulConds(wider);
    if (conds != MeaningfulConds(narrower)) return false;
    if ((conds & CondRemotePort) && !PortRangesCover(wider.remotePorts, narrower.remotePorts))
        return false;
    if ((conds & CondLocalPort) && !PortRangesCover(wider.localPorts, narrower.localPorts))
        return false;
    Rule comparable = narrower;
    comparable.remotePorts = wider.remotePorts;
    comparable.localPorts = wider.localPorts;
    return SameRule(wider, comparable);
}

} // анонимное пространство имён

namespace {

std::vector<std::wstring> CatalogFolders(const std::wstring& folder = {}) {
    auto shipped = TemplateDirectory(), user = UserTemplateDirectory();
    if (!folder.empty() && !EqualNoCase(folder, shipped) && !EqualNoCase(folder, user)) return {folder};
    return {std::move(shipped), std::move(user)};
}

DWORD ReadCatalog(std::span<const std::wstring> folders, std::shared_ptr<Data::Catalog>& data,
                  std::wstring* errorFile, const std::wstring& replacement = {},
                  const Ini* replacementIni = nullptr) {
    std::vector<std::wstring> files;
    for (const auto& folder : folders) {
        WIN32_FIND_DATAW entry{};
        HANDLE find = FindFirstFileW((folder + L"\\*.ini").c_str(), &entry);
        if (find != INVALID_HANDLE_VALUE) {
            do {
                if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) files.push_back(folder + L"\\" + entry.cFileName);
            } while (FindNextFileW(find, &entry));
            const DWORD error = GetLastError();
            FindClose(find);
            if (error != ERROR_NO_MORE_FILES) {
                if (errorFile) *errorFile = folder;
                return error;
            }
        } else {
            const DWORD error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) {
                if (errorFile) *errorFile = folder;
                return error;
            }
        }
    }
    if (replacementIni && std::none_of(files.begin(), files.end(), [&](const auto& path) {
            return EqualNoCase(path, replacement);
        })) files.push_back(replacement);
    std::sort(files.begin(), files.end());
    data = std::make_shared<Data::Catalog>();
    data->presets.reserve(files.size());
    NetworkCache networks;
    const WORD language = TemplateLanguage();
    for (const auto& path : files) {
        if (!replacementIni && EqualNoCase(path, replacement)) continue;
        Ini ini;
        DWORD error = ERROR_SUCCESS;
        if (replacementIni && EqualNoCase(path, replacement)) ini = *replacementIni;
        else error = ReadIni(path, ini);
        if (error == ERROR_SUCCESS && !ParseFile(std::move(ini), *data, networks, language)) error = ERROR_BAD_FORMAT;
        if (error != ERROR_SUCCESS) {
            if (errorFile) *errorFile = path;
            return error;
        }
    }
    std::stable_sort(data->presets.begin(), data->presets.end(), [](const auto& a, const auto& b) {
        return a.order < b.order;
    });
    data->rules.shrink_to_fit();
    data->locations.shrink_to_fit();
    return ERROR_SUCCESS;
}

} // анонимное пространство имён

WORD TemplateLanguage() {
    size_t count = 0;
    const UiLangInfo* languages = UiLangs(count);
    for (size_t i = 0; i < count; ++i)
        if (languages[i].lang == CurrentUiLang()) return languages[i].winLangId;
    return MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
}

std::wstring TemplateDirectory() {
#ifdef FIREWALLX_TEST_VERDICTS
    if (PresetCatalogProbe::defaultDirectory) return *PresetCatalogProbe::defaultDirectory;
#endif
    return ModuleDirFile(L"templates");
}

std::wstring UserTemplateDirectory() {
#ifdef FIREWALLX_TEST_VERDICTS
    if (PresetCatalogProbe::defaultDirectory) return *PresetCatalogProbe::defaultDirectory + L"\\user_templates";
#endif
    return ModuleDirFile(L"user_templates");
}

DWORD Load(const std::wstring& directory, std::wstring* errorFile) {
    // Повторные загрузки сериализованы, но читатели прежнего снимка не блокируются.
    std::lock_guard lock(loadMutex);
    if (errorFile) errorFile->clear();
    std::shared_ptr<Data::Catalog> data;
    const auto folders = directory.empty() ? CatalogFolders() : std::vector{directory};
    const DWORD error = ReadCatalog(folders, data, errorFile);
    if (error == ERROR_SUCCESS) catalog.store(std::move(data));
    return error;
}

std::wstring TemplateText(const TemplateDocument& document, std::wstring_view key, WORD language) {
    if (!language) language = TemplateLanguage();
    const auto get = [&](WORD id) -> std::wstring {
        const auto strings = document.translations.find(id);
        if (strings == document.translations.end()) return {};
        const auto value = strings->second.find(key);
        return value == strings->second.end() ? std::wstring() : value->second;
    };
    std::wstring text = get(language);
    if (text.empty()) text = get(0x0409);
    if (text.empty()) {
        for (const auto& [id, strings] : document.translations) {
            const auto value = strings.find(key);
            if (value != strings.end() && !value->second.empty()) return value->second;
        }
    }
    return text;
}

DWORD ReadTemplate(const std::wstring& path, TemplateDocument& document) {
    Ini ini;
    TemplateDocument result;
    DWORD error = ReadIni(path, ini, &result.originalBytes);
    if (error != ERROR_SUCCESS) return error;
    Data::Catalog parsed;
    NetworkCache cache;
    if (!ParseFile(ini, parsed, cache, TemplateLanguage())) return ERROR_BAD_FORMAT;
    result.sourcePath = path;
    const auto& bytes = result.originalBytes;
    if (bytes.starts_with("\xff\xfe")) result.encoding = TemplateEncoding::Utf16Le;
    else if (bytes.starts_with("\xfe\xff")) result.encoding = TemplateEncoding::Utf16Be;
    else if (bytes.starts_with("\xef\xbb\xbf")) result.encoding = TemplateEncoding::Utf8Bom;
    result.settings = std::move(ini[L"template"]);
    for (const wchar_t* key : {L"host", L"id", L"nameformat", L"servicenameformat", L"servicetitleformat"}) {
        const auto field = result.settings.find(key);
        if (field != result.settings.end()) field->second = Lower(field->second);
    }
    if (ini.contains(L"discovery")) result.discovery = std::move(ini[L"discovery"]);
    for (auto& [section, fields] : ini) {
        if (!section.starts_with(L"strings.")) continue;
        uint32_t language = 0;
        Number(std::wstring_view(section).substr(8), UINT16_MAX, language, 16);
        result.translations[static_cast<WORD>(language)].merge(fields);
    }
    uint32_t count = 0;
    Number(result.settings[L"rules"], 4096, count);
    for (uint32_t i = 1; i <= count; ++i) {
        Data::NetworkRule network;
        if (!ParseNetwork(std::move(ini[L"rule." + std::to_wstring(i)]), network,
                          parsed, cache, parsed.presets.front())) return ERROR_BAD_FORMAT;
        TemplateRule item;
        item.rule = *network.rule;
        item.rule.id = i; // Локальная идентичность сохраняет переводы при перестановке строк.
        item.nameKey = network.name;
        item.bindServices = network.bindServices;
        item.rule.name = TemplateText(result, item.nameKey);
        item.rule.SyncName();
        item.originalName = item.rule.name;
        result.rules.push_back(std::move(item));
    }
    std::stable_sort(result.rules.begin(), result.rules.end(), [](const auto& a, const auto& b) {
        return a.rule.priority < b.rule.priority;
    });
    document = std::move(result);
    return ERROR_SUCCESS;
}

namespace {

std::wstring LanguageSection(WORD language) {
    wchar_t key[20]{};
    swprintf_s(key, L"strings.%04x", language);
    return key;
}

bool IniValue(std::wstring_view value) {
    return value.find_first_of(std::wstring_view(L"\0\r\n", 3)) == std::wstring_view::npos;
}

bool DocumentIni(const TemplateDocument& document, Ini& ini) {
    if (document.rules.empty() || document.rules.size() > 4096) return false;
    const auto host = document.settings.find(L"host");
    const bool serviceHost = host != document.settings.end() && (host->second == L"service" ||
        host->second == L"app_service" || host->second == L"system_service_group");
    ini[L"template"] = document.settings;
    ini[L"template"][L"rules"] = std::to_wstring(document.rules.size());
    if (!document.discovery.empty()) ini[L"discovery"] = document.discovery;
    for (const auto& [language, strings] : document.translations)
        ini[LanguageSection(language)] = strings;
    for (size_t i = 0; i < document.rules.size(); ++i) {
        const TemplateRule& item = document.rules[i];
        const Rule& rule = item.rule;
        const RuleScope scope = host != document.settings.end() && host->second == L"postapp_pid_zero"
            ? RuleScope::PostApp : RuleScope::App;
        if (rule.scope != scope || (item.bindServices && (!serviceHost || !rule.services.empty()))) return false;
        Fields& fields = ini[L"rule." + std::to_wstring(i + 1)];
        fields[L"autoname"] = rule.autoName ? L"1" : L"0";
        if (!rule.autoName) {
            std::wstring key = item.nameKey;
            if (key.empty() || rule.name != item.originalName) {
                // Новая подпись получает отдельный ключ, не меняя переводы других правил.
                key = L"editor_rule_" + std::to_wstring(i + 1);
                const auto used = [&](const std::wstring& candidate) {
                    return std::any_of(ini.begin(), ini.end(), [&](const auto& section) {
                        return section.first.starts_with(L"strings.") && section.second.contains(candidate);
                    });
                };
                while (used(key)) key += L'_';
                for (auto& [section, strings] : ini) {
                    if (!section.starts_with(L"strings.")) continue;
                    const auto original = strings.find(item.nameKey);
                    if (original != strings.end()) strings[key] = original->second;
                }
                ini[LanguageSection(TemplateLanguage())][key] = rule.name;
            }
            fields[L"name"] = std::move(key);
        }
        fields[L"enabled"] = rule.enabled ? L"1" : L"0";
        fields[L"priority"] = std::to_wstring(rule.priority);
        // Даже выключенный протокол хранится числом: Conditions отдельно задаёт его включение.
        fields[L"protocol"] = std::to_wstring(static_cast<unsigned>(rule.proto));
        fields[L"direction"] = rule.dir == Dir::In ? L"in" : rule.dir == Dir::Out ? L"out" : L"any";
        fields[L"action"] = rule.action == RuleAction::Allow ? L"allow" : rule.action == RuleAction::Block ? L"block" : L"drop";
        fields[L"conditions"] = std::to_wstring(rule.conds);
        fields[L"conditionflags"] = std::to_wstring(rule.conditionFlags);
        fields[L"interface"] = rule.interfaceName;
        const auto addresses = [](const auto& items) {
            std::wstring value;
            for (const auto& address : items) {
                if (!value.empty()) value += L';';
                value += address.Token();
            }
            return value;
        };
        fields[L"remoteaddresses"] = addresses(rule.remoteAddrs);
        fields[L"localaddresses"] = addresses(rule.localAddrs);
        fields[L"remoteports"] = RuleDialogs::PortsToText(rule.remotePorts);
        fields[L"localports"] = RuleDialogs::PortsToText(rule.localPorts);
        fields[L"icmptypes"] = RuleDialogs::IcmpTypesToText(rule.icmpTypes);
        if (!item.bindServices) {
            std::wstring services;
            for (const auto& service : rule.services) {
                if (!services.empty()) services += L';';
                services += service.name;
            }
            fields[L"services"] = std::move(services);
        }
    }
    for (const auto& [section, fields] : ini) {
        if (section.empty() || !IniValue(section) || section.find_first_of(L"[]") != std::wstring::npos) return false;
        for (const auto& [key, value] : fields)
            if (key.empty() || !IniValue(key) || key.front() == L';' || key.front() == L'#' ||
                key.front() == L'[' || key.find(L'=') != std::wstring::npos || key != Lower(Trim(key)) ||
                !IniValue(value) || value != Trim(value)) return false;
    }
    return true;
}

DWORD EncodeDocument(const Ini& ini, TemplateEncoding encoding, std::string& bytes) {
    std::wstring text;
    const auto append = [&](const std::wstring& section, const Fields& fields) {
        text += L"[" + section + L"]\r\n";
        for (const auto& [key, value] : fields) text += key + L"=" + value + L"\r\n";
        text += L"\r\n";
    };
    append(L"template", ini.at(L"template"));
    const auto discovery = ini.find(L"discovery");
    if (discovery != ini.end()) append(discovery->first, discovery->second);
    for (size_t i = 1; i <= 4096; ++i) {
        const auto section = ini.find(L"rule." + std::to_wstring(i));
        if (section == ini.end()) break;
        append(section->first, section->second);
    }
    for (const auto& [section, fields] : ini)
        if (section.starts_with(L"strings.")) append(section, fields);
    if (encoding == TemplateEncoding::Utf16Le || encoding == TemplateEncoding::Utf16Be) {
        const bool little = encoding == TemplateEncoding::Utf16Le;
        bytes = little ? "\xff\xfe" : "\xfe\xff";
        for (wchar_t c : text) {
            bytes += static_cast<char>(little ? c & 255 : c >> 8);
            bytes += static_cast<char>(little ? c >> 8 : c & 255);
        }
    } else {
        const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
            static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        if (!length) return GetLastError();
        bytes = encoding == TemplateEncoding::Utf8Bom ? "\xef\xbb\xbf" : "";
        const size_t offset = bytes.size();
        bytes.resize(offset + static_cast<size_t>(length));
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
                static_cast<int>(text.size()), bytes.data() + offset, length, nullptr, nullptr)) return GetLastError();
    }
    return bytes.size() > 16 * 1024 * 1024 ? ERROR_FILE_TOO_LARGE : ERROR_SUCCESS;
}

TemplateFields ApplicationDiscovery(const std::wstring& path) {
    if (path.size() <= 3 || path[1] != L':' || path[2] != L'\\') return {};
    auto drive = FoldCaseCopy(path.substr(0, 2));
    if (drive[0] < L'A' || drive[0] > L'Z') return {};
    if (EqualNoCase(drive, std::wstring_view(SystemDirectory()).substr(0, 2))) drive = L"system";
    const struct { const KNOWNFOLDERID* id; const wchar_t* key; bool mirror = false; } roots[] = {
        {&FOLDERID_ProgramFiles, L"programfiles", true}, {&FOLDERID_ProgramFilesX86, L"programfiles", true},
        {&FOLDERID_ProgramFilesCommon, L"commonprogramfiles", true},
        {&FOLDERID_ProgramFilesCommonX86, L"commonprogramfiles", true},
        {&FOLDERID_LocalAppData, L"localappdata"}, {&FOLDERID_RoamingAppData, L"roamingappdata"},
        {&FOLDERID_ProgramData, L"programdata", true}, {&FOLDERID_Windows, L"windows"},
        {&FOLDERID_Profile, L"userprofile"}, {&FOLDERID_Public, L"public"},
        {&FOLDERID_Desktop, L"desktop"}, {&FOLDERID_Documents, L"documents"},
        {&FOLDERID_Downloads, L"downloads"}
    };
    const wchar_t* key = L"driveroot";
    size_t length = 3;
    bool exact = false;
    for (const auto& root : roots) {
        PWSTR folder = nullptr;
        if (FAILED(SHGetKnownFolderPath(*root.id, KF_FLAG_DONT_VERIFY, nullptr, &folder))) continue;
        std::wstring prefix(folder);
        CoTaskMemFree(folder);
        std::replace(prefix.begin(), prefix.end(), L'/', L'\\');
        if (prefix.size() < 3 || prefix[1] != L':' || prefix[2] != L'\\') continue;
        if (!prefix.ends_with(L'\\')) prefix += L'\\';
        if (path.size() <= prefix.size()) continue;
        const auto start = std::wstring_view(path).substr(0, prefix.size());
        const bool same = EqualNoCase(start, prefix);
        // На другой диск переносим только установочные корни, как и генератор.
        if (!same && root.mirror) prefix[0] = path[0];
        if (!EqualNoCase(start, prefix)) continue;
        // Настоящий корень важнее перенесённого; среди равных выбираем самый вложенный.
        if ((same && !exact) || (same == exact && prefix.size() > length)) {
            key = root.key;
            length = prefix.size();
            exact = same;
        }
    }
    return {{L"drives", drive}, {key, path.substr(length)}};
}

} // анонимное пространство имён

DWORD SaveTemplate(const std::wstring& path, TemplateDocument& document, std::wstring* errorFile) {
    std::lock_guard lock(loadMutex);
    if (errorFile) *errorFile = path;
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos || !EqualNoCase(path.substr(path.size() > 4 ? path.size() - 4 : 0), L".ini"))
        return ERROR_INVALID_NAME;
    const std::wstring folder = path.substr(0, slash);
    const bool replacing = !document.sourcePath.empty() && EqualNoCase(path, document.sourcePath);
    Ini ini;
    if (!DocumentIni(document, ini)) return ERROR_BAD_FORMAT;
    std::shared_ptr<Data::Catalog> data;
    DWORD error = ReadCatalog(CatalogFolders(folder), data, errorFile, path, &ini);
    if (error != ERROR_SUCCESS) return error;
    std::string bytes;
    error = EncodeDocument(ini, document.encoding, bytes);
    if (error != ERROR_SUCCESS) return error;
    // Держим исходник без FILE_SHARE_WRITE: проверка конфликта и замена не допускают записи поверх правок.
    HANDLE source = INVALID_HANDLE_VALUE;
    if (replacing) {
        source = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (source == INVALID_HANDLE_VALUE) return GetLastError();
        LARGE_INTEGER size{};
        std::string original(document.originalBytes.size(), '\0');
        DWORD read = 0;
        if (!GetFileSizeEx(source, &size)) error = GetLastError();
        else if (size.QuadPart != static_cast<LONGLONG>(original.size())) error = ERROR_REVISION_MISMATCH;
        else if (!ReadFile(source, original.data(), static_cast<DWORD>(original.size()), &read, nullptr)) error = GetLastError();
        else if (read != original.size() || original != document.originalBytes) error = ERROR_REVISION_MISMATCH;
    }
    if (errorFile) *errorFile = path;
    wchar_t temporary[MAX_PATH]{};
    if (error == ERROR_SUCCESS && !GetTempFileNameW(folder.c_str(), L"fxt", 0, temporary)) error = GetLastError();
    if (error == ERROR_SUCCESS) {
        HANDLE file = CreateFileW(temporary, GENERIC_WRITE, 0, nullptr, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) error = GetLastError();
        else {
            DWORD written = 0;
            if (!WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr)) error = GetLastError();
            else if (written != bytes.size()) error = ERROR_WRITE_FAULT;
            if (error == ERROR_SUCCESS && !FlushFileBuffers(file)) error = GetLastError();
            CloseHandle(file);
        }
    }
    TemplateDocument verified;
    if (error == ERROR_SUCCESS) error = ReadTemplate(temporary, verified);
    if (error == ERROR_SUCCESS) {
        const bool moved = replacing ? ReplaceFileW(path.c_str(), temporary, nullptr, 0, nullptr, nullptr)
            : MoveFileExW(temporary, path.c_str(), MOVEFILE_WRITE_THROUGH);
        if (!moved) error = GetLastError();
    }
    if (source != INVALID_HANDLE_VALUE) CloseHandle(source);
    if (error != ERROR_SUCCESS) {
        if (*temporary) DeleteFileW(temporary);
        return error;
    }
    catalog.store(std::move(data));
    verified.sourcePath = path;
    document = std::move(verified);
    if (errorFile) errorFile->clear();
    return ERROR_SUCCESS;
}

DWORD DeleteTemplate(const std::wstring& path, std::wstring* errorFile) {
    std::lock_guard lock(loadMutex);
    if (errorFile) *errorFile = path;
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos || !EqualNoCase(path.substr(path.size() > 4 ? path.size() - 4 : 0), L".ini"))
        return ERROR_INVALID_NAME;
    // Проверяем оставшиеся шаблоны до удаления, не читая удаляемый INI.
    std::shared_ptr<Data::Catalog> data;
    const DWORD error = ReadCatalog(CatalogFolders(path.substr(0, slash)), data, errorFile, path);
    if (error != ERROR_SUCCESS) return error;
    if (!DeleteFileW(path.c_str())) return GetLastError();
    catalog.store(std::move(data));
    if (errorFile) errorFile->clear();
    return ERROR_SUCCESS;
}

DWORD TemplateFromRules(const std::wstring& appPath, const std::wstring& title,
                       std::span<const Rule> rules, TemplateDocument& document) {
    if (appPath.empty() || title.empty() || rules.empty() || rules.size() > 4096 ||
        !IniValue(title)) return ERROR_INVALID_PARAMETER;
    std::wstring path;
    if (!pipe_support::NormalizePath(appPath, path)) return ERROR_INVALID_PARAMETER;
    const DWORD longSize = path.size() > 3 && path[1] == L':' && path[2] == L'\\'
        ? GetLongPathNameW(path.c_str(), nullptr, 0) : 0;
    if (longSize && longSize <= 32768) {
        std::wstring longPath(longSize, L'\0');
        const DWORD length = GetLongPathNameW(path.c_str(), longPath.data(), longSize);
        if (length && length < longSize) {
            longPath.resize(length);
            path = std::move(longPath);
        }
    }
    TemplateDocument result;
    result.settings = {{L"id", L"application"}, {L"host", L"app"},
        {L"executables", std::wstring(FileName(path))},
        {L"generate", L"1"}, {L"rules", std::to_wstring(rules.size())}};
    auto& strings = result.translations[TemplateLanguage()];
    strings[L"application"] = title;
    std::wstring services;
    bool serviceHost = false;
    for (const Rule& rule : rules) {
        if (rule.scope != RuleScope::App || !EqualNoCase(rule.appPath, appPath) ||
            (!rule.autoName && (rule.name.empty() || !IniValue(rule.name)))) return ERROR_INVALID_PARAMETER;
        if (rule.conds & CondService) {
            serviceHost = true;
            if (rule.services.empty()) services = L"*";
            for (const auto& service : rule.services) {
                if (Listed(services, L"*") || Listed(services, service.name)) continue;
                if (!services.empty()) services += L';';
                services += service.name;
            }
        }
        TemplateRule item;
        item.rule = rule;
        item.rule.id = result.rules.size() + 1;
        item.rule.appPath.clear();
        item.rule.appName.clear();
        item.originalName = rule.name;
        item.nameKey = L"rule_" + std::to_wstring(item.rule.id);
        if (!rule.autoName) strings[item.nameKey] = rule.name;
        result.rules.push_back(std::move(item));
    }
    if (serviceHost) {
        result.settings[L"host"] = L"app_service";
        result.settings[L"services"] = std::move(services);
        result.settings[L"servicetitleformat"] = L"service_title";
        strings[L"service_title"] = LoadStringRes(IDS_TEMPLATE_RULE_FORMAT);
    }
    result.discovery = ApplicationDiscovery(path);
    document = std::move(result);
    return ERROR_SUCCESS;
}

std::wstring LocalizedText(std::wstring_view key) {
    const auto data = catalog.load();
    for (const auto& preset : data->presets) {
        const auto text = Text(preset, key);
        if (!text.empty()) return std::wstring(text);
    }
    return {};
}

std::wstring LocalizedFormat(std::wstring_view key, std::initializer_list<std::wstring_view> arguments) {
    const auto data = catalog.load();
    for (const auto& preset : data->presets)
        if (!Text(preset, key).empty()) return Format(preset, key, arguments);
    return {};
}

bool StrictlyCovers(const std::vector<Rule>& wider, const std::vector<Rule>& narrower) {
    const auto covers = [](const std::vector<Rule>& outer, const std::vector<Rule>& inner) {
        return std::all_of(inner.begin(), inner.end(), [&](const Rule& rule) {
            return std::any_of(outer.begin(), outer.end(), [&](const Rule& candidate) {
                return RuleCovers(candidate, rule);
            });
        });
    };
    return covers(wider, narrower) && !covers(narrower, wider);
}

std::vector<Choice> Suggest(const AskRequest& request) {
    const auto data = catalog.load();
    std::vector<Choice> choices;
    if (request.ownerAmbiguous) return choices;
    const bool postAppPidZero = request.key.source == TrafficSource::Host &&
        request.appPath.empty() && request.pid == 0;
    if (request.appPath.empty() && !postAppPidZero) return choices;
    const std::wstring_view executable = FileName(request.appPath);
    const bool systemImage = EqualNoCase(request.appPath,
        SystemDirFile(std::wstring(executable).c_str()));
    const bool serviceApp = std::any_of(data->presets.begin(), data->presets.end(),
        [&](const Data::Preset& preset) {
            return Listed(preset.executables, executable) &&
                (preset.host == Data::Host::AppService ||
                 (systemImage && (preset.host == Data::Host::Service ||
                  preset.host == Data::Host::SystemServiceGroup ||
                  preset.host == Data::Host::ServiceFallback)));
        });

    // SCM знает состав процесса, но не владельца отдельного пакета. Несколько
    // служб — не повод угадать одну по порту. Для явно указанной группы
    // разрешаем только процессы, все службы которых входят в этот список.
    // Без живого исходного дескриптора нельзя доверять повторно занятому PID.
    ServiceInfo::HostedServices hosted;
    const ServiceEntry* service = nullptr;
    if (serviceApp && request.process &&
        request.process->pid == request.pid && request.process->alive()) {
        hosted = ServiceInfo::ServicesOfPid(request.pid, true);
        if (hosted && hosted->size() == 1 && hosted->front().pid == request.pid)
            service = &hosted->front();
    }

    const MatchQuery query = request.ToQuery();
    for (const Data::Preset& preset : data->presets) {
        if (preset.host == Data::Host::PostAppPidZero) {
            if (!postAppPidZero || (request.dir != Dir::Out && request.dir != Dir::In)) continue;
        } else if (request.appPath.empty() || !Listed(preset.executables, executable)) {
            continue;
        }
        const bool servicePreset = preset.host == Data::Host::Service ||
                                   preset.host == Data::Host::AppService;
        const bool groupPreset = preset.host == Data::Host::SystemServiceGroup;
        std::vector<ServiceItem> serviceGroup;
        ServiceItem serviceCondition;
        if (servicePreset) {
            if (!service) continue;
            const std::wstring_view pattern = ListedService(preset.services, service->name);
            if (pattern.empty()) continue;
            if (preset.host == Data::Host::Service && !systemImage) continue;
            if (pattern.find(L'*') != std::wstring_view::npos) {
                serviceCondition.name = pattern;
            } else {
                serviceCondition = {service->name, service->display};
            }
        } else if (groupPreset) {
            if (!systemImage || !hosted || hosted->empty() ||
                !std::all_of(hosted->begin(), hosted->end(), [&](const ServiceEntry& entry) {
                    return entry.pid == request.pid && !ListedService(preset.services, entry.name).empty();
                })) continue;
            serviceGroup = BuildServiceGroup(preset.services, *hosted);
            if (serviceGroup.empty()) continue;
        } else if (preset.host == Data::Host::ServiceFallback) {
            if (!systemImage || service) continue;
        } else if (preset.host == Data::Host::Kernel) {
            if (!EqualNoCase(request.appPath, KernelImagePath())) continue;
        }

        Choice choice;
        choice.id = preset.id;
        choice.autoWithoutSignature = preset.autoWithoutSignature;
        choice.title = Text(preset, preset.id);
        if (servicePreset)
            choice.title = Format(preset, preset.serviceTitleFormat,
                {choice.title, serviceCondition.name});
        bool matches = false;
        for (const Data::NetworkRule& network : preset.rules) {
            Rule rule = BuildRule(request, preset, network,
                servicePreset ? &serviceCondition : nullptr, serviceGroup);
            if (RuleStore::MatchesRule(rule, query)) matches = true;
            choice.rules.push_back(std::move(rule));
        }
        if (matches) choices.push_back(std::move(choice));
    }
    return choices;
}

size_t Apply(RuleStore& store, const AskRequest& request, const std::vector<Rule>& rules, bool requireSave) {
    const bool postAppPidZero = request.key.source == TrafficSource::Host &&
        request.appPath.empty() && request.pid == 0 && !request.ownerAmbiguous;
    if (request.appPath.empty() && !postAppPidZero) return 0;
    std::vector<Rule> candidates;
    for (const Rule& rule : rules) {
        if (postAppPidZero) {
            if (!rule.isPostApp() || !(rule.conds & CondPidZero)) continue;
        } else if (rule.scope != RuleScope::App || !EqualNoCase(rule.appPath, request.appPath)) continue;
        candidates.push_back(rule);
    }
    return store.AddMissingRules(std::move(candidates), SameRule, true, requireSave);
}

bool ExcludedFromGeneration(std::wstring_view path) {
    const auto data = catalog.load();
    return Listed(data->excludedFromGeneration, FileName(path));
}

std::vector<SearchLocation> SearchLocations() {
    const auto data = catalog.load();
    return data->locations;
}

std::vector<std::wstring> Executables() {
    const auto data = catalog.load();
    std::vector<std::wstring> result;
    for (const Data::Preset& preset : data->presets) {
        if (!preset.generate) continue;
        std::wstring_view names = preset.executables;
        while (!names.empty()) {
            const size_t end = names.find(L';');
            const auto name = Trim(names.substr(0, end));
            if (!name.empty() && !Listed(data->excludedFromGeneration, name) &&
                std::none_of(result.begin(), result.end(),
                    [&](const std::wstring& item) { return EqualNoCase(item, name); }))
                result.emplace_back(name);
            if (end == std::wstring_view::npos) break;
            names.remove_prefix(end + 1);
        }
    }
    return result;
}

bool MayUseService(std::wstring_view executable, std::wstring_view service) {
    const auto data = catalog.load();
    if (!executable.empty() && Listed(data->excludedFromGeneration, FileName(executable))) return false;
    return std::any_of(data->presets.begin(), data->presets.end(),
        [&](const Data::Preset& preset) {
            const bool serviceHost = preset.host == Data::Host::Service ||
                preset.host == Data::Host::AppService || preset.host == Data::Host::SystemServiceGroup;
            return preset.generate && serviceHost && (executable.empty() || Listed(preset.executables, executable)) &&
                !ListedService(preset.services, service).empty();
        });
}

bool RequiresServiceDll(std::wstring_view executable, std::wstring_view service) {
    const auto data = catalog.load();
    return std::any_of(data->presets.begin(), data->presets.end(), [&](const Data::Preset& preset) {
        return preset.generate && preset.requireServiceDll && Listed(preset.executables, executable) &&
            !ListedService(preset.services, service).empty();
    });
}

bool RequiresSignature(std::wstring_view executable) {
    const auto data = catalog.load();
    return std::any_of(data->presets.begin(), data->presets.end(), [&](const Data::Preset& preset) {
        return preset.generate && !preset.autoWithoutSignature && Listed(preset.executables, executable);
    });
}

bool CanGenerateWithoutSignature(std::wstring_view executable) {
    const auto data = catalog.load();
    return std::any_of(data->presets.begin(), data->presets.end(), [&](const Data::Preset& preset) {
        return preset.generate && preset.autoWithoutSignature && Listed(preset.executables, executable);
    });
}

std::vector<Rule> Generate(const std::wstring& path, const std::vector<ServiceEntry>& services,
                           bool signatureTrusted) {
    const auto data = catalog.load();
    std::vector<Rule> result;
    if (path.empty() || Listed(data->excludedFromGeneration, FileName(path))) return result;
    const std::wstring_view executable = FileName(path);
    AskRequest request;
    request.appPath = path;
    request.appName = std::wstring(executable);
    for (const Data::Preset& preset : data->presets) {
        if (!preset.generate || !Listed(preset.executables, executable) ||
            (!signatureTrusted && !preset.autoWithoutSignature)) continue;
        // Без привязки к службе резервная заготовка разрешила бы трафик
        // любых служб в svchost, в том числе не прошедших проверку.
        if (preset.host == Data::Host::ServiceFallback ||
            preset.host == Data::Host::PostAppPidZero) continue;
        if (preset.host == Data::Host::Kernel && !EqualNoCase(path, KernelImagePath())) continue;
        if ((preset.host == Data::Host::Service || preset.host == Data::Host::SystemServiceGroup) &&
            !EqualNoCase(path, SystemDirFile(std::wstring(executable).c_str()))) continue;

        std::vector<ServiceItem> matched;
        if (preset.host == Data::Host::Service || preset.host == Data::Host::AppService ||
            preset.host == Data::Host::SystemServiceGroup) {
            for (const ServiceEntry& service : services) {
                const std::wstring_view pattern = ListedService(preset.services, service.name);
                if (pattern.empty()) continue;
                ServiceItem condition{service.name, service.display};
                if (pattern.find(L'*') != std::wstring_view::npos)
                    condition = {std::wstring(pattern), {}};
                if (std::none_of(matched.begin(), matched.end(), [&](const ServiceItem& item) {
                    return EqualNoCase(item.name, condition.name);
                })) matched.push_back(std::move(condition));
            }
            if (matched.empty()) continue;
        }
        if (preset.host == Data::Host::Service || preset.host == Data::Host::AppService) {
            // Маска из каталога сохраняется после проверки хотя бы одного экземпляра.
            for (const ServiceItem& service : matched)
                AppendRules(result, request, preset, &service, {});
        } else {
            AppendRules(result, request, preset, nullptr, matched);
        }
    }
    return result;
}

std::vector<Rule> GenerateSystem() {
    const auto data = catalog.load();
    std::vector<Rule> result;
    const AskRequest request;
    for (const Data::Preset& preset : data->presets) {
        if (!preset.generate || preset.host != Data::Host::PostAppPidZero) continue;
        AppendRules(result, request, preset, nullptr, {});
    }
    return result;
}

bool CanAutoWithoutSignature(const AskRequest& request) {
    if (request.key.source != TrafficSource::Host || !request.appPath.empty() ||
        request.ownerAmbiguous || request.pid != 0 ||
        (request.dir != Dir::Out && request.dir != Dir::In)) return false;
    const auto data = catalog.load();
    // Это только допуск в очередь. Адреса, порты и остальные условия
    // проверяются Suggest перед созданием правила, как и после проверки подписи.
    return std::any_of(data->presets.begin(), data->presets.end(), [&](const Data::Preset& preset) {
        return preset.host == Data::Host::PostAppPidZero && preset.autoWithoutSignature &&
            std::any_of(preset.rules.begin(), preset.rules.end(),
            [&](const Data::NetworkRule& network) {
                const Rule& rule = *network.rule;
                return (!rule.protoFixed() || rule.proto == request.key.proto) &&
                    (!(rule.conds & CondDirection) || rule.dir == request.dir);
            });
    });
}

size_t ApplyGenerated(RuleStore& store, std::vector<Rule> rules) {
    return store.AddMissingRules(std::move(rules), SameRule);
}

size_t ApplySelected(RuleStore& store, const AskRequest& request, std::vector<Rule> rules, bool requireSave) {
    // Пользователь выбрал показанный набор условий. Пока окно было открыто,
    // источник наследования мог измениться: применяем набор к актуальной группе,
    // не меняя выбранные сетевые и сервисные ограничения.
    for (Rule& rule : rules) {
        if (rule.scope != RuleScope::App) continue;
        rule.appPath = request.appPath;
        rule.appName = request.appName;
    }
    return Apply(store, request, rules, requireSave);
}

#ifdef FIREWALLX_TEST_VERDICTS
bool CatalogContainsText(std::wstring_view text) {
    return catalog.load()->texts.contains(text);
}

PresetCatalogProbe::Snapshot InspectCatalog() {
    const auto data = catalog.load();
    PresetCatalogProbe::Snapshot snapshot;
    snapshot.presets = data->presets.size();
    snapshot.rules = data->rules.size();
    snapshot.texts = data->texts.size();
    for (const auto& text : data->texts) snapshot.textCharacters += text.size();
    std::set<std::wstring_view> localized;
    for (const auto& preset : data->presets) {
        snapshot.ruleReferences += preset.rules.size();
        snapshot.localizedStrings += preset.strings.size();
        for (const auto& entry : preset.strings) localized.insert(entry.second);
    }
    snapshot.uniqueLocalizedStrings = localized.size();
    snapshot.locations = data->locations.size();
    snapshot.lifetime = data;
    return snapshot;
}
#endif

} // namespace RulePresets

#ifdef FIREWALLX_TEST_VERDICTS
PresetCatalogProbe::Snapshot PresetCatalogProbe::Inspect() {
    return RulePresets::InspectCatalog();
}

bool PresetCatalogProbe::ContainsText(std::wstring_view text) {
    return RulePresets::CatalogContainsText(text);
}
#endif
