#pragma once
#include <psapi.h>

namespace {

size_t EditorPrivateBytes() {
    PROCESS_MEMORY_COUNTERS_EX memory{};
    Require(K32GetProcessMemoryInfo(GetCurrentProcess(),
        reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)) != FALSE,
        "cannot measure rule editor memory");
    return memory.PrivateUsage;
}

struct AddressMemoryProbe {
    static inline AddressMemoryProbe* active = nullptr;
    size_t count = 0, baseline = 0;
    size_t appBytes = 0, ruleBytes = 0, addressBytes = 0;
    std::array<AddrItem, 3> samples;
    HWND app = nullptr, rule = nullptr;
    unsigned stage = 0;
    ULONGLONG started = GetTickCount64();
    std::string error;

    void Check(bool value, const char* message) {
        if (!value && error.empty()) error = message;
    }
    static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
        if (!active) return;
        auto& p = *active;
        const HWND dialog = Ui::ModalWindow();
        if (!dialog) return;
        if (GetTickCount64() - p.started > 20000) {
            p.Check(false, "large address editor automation timed out");
            PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
            return;
        }
        if (p.stage == 0 && GetDlgItem(dialog, 400)) {
            p.app = dialog;
            p.appBytes = EditorPrivateBytes();
            p.stage = 1;
            PostMessageW(dialog, WM_COMMAND, 402, 0);
        } else if (p.stage == 1 && GetDlgItem(dialog, 300)) {
            p.rule = dialog;
            p.ruleBytes = EditorPrivateBytes();
            wchar_t value[1024]{};
            ListView_GetItemText(GetDlgItem(dialog, 300), 6, 1, value, static_cast<int>(std::size(value)));
            p.Check(wcslen(value) < 512, "condition table retains the complete imported address text");
            p.stage = 2;
            NMLINK link{};
            link.hdr = {GetDlgItem(dialog, 304), 304, NM_CLICK};
            wcscpy_s(link.item.szID, RuleLink::kRAddr);
            SendMessageW(dialog, WM_NOTIFY, 304, reinterpret_cast<LPARAM>(&link));
        } else if (p.stage == 2 && GetDlgItem(dialog, 169)) {
            p.addressBytes = EditorPrivateBytes();
            const HWND list = GetDlgItem(dialog, 169);
            p.Check(ListView_GetItemCount(list) == static_cast<int>(p.count),
                    "large address list lost rows");
            const int indices[]{0, static_cast<int>(p.count / 2), static_cast<int>(p.count - 1)};
            for (size_t i = 0; i < std::size(indices); ++i) {
                wchar_t text[512]{};
                ListView_EnsureVisible(list, indices[i], FALSE);
                ListView_GetItemText(list, indices[i], 0, text, static_cast<int>(std::size(text)));
                p.Check(text == p.samples[i].Text(), "large address row text or scrolling is wrong");
                const auto expected = p.samples[i].Text();
                LVFINDINFOW find{};
                find.flags = LVFI_STRING;
                find.psz = expected.c_str();
                p.Check(ListView_FindItem(list, indices[i] - 1, &find) == indices[i],
                        "large address list lost native text search");
            }
            const auto firstText = p.samples.front().Text();
            LVFINDINFOW wrap{};
            wrap.flags = LVFI_STRING | LVFI_PARTIAL | LVFI_WRAP;
            wrap.psz = firstText.c_str();
            p.Check(ListView_FindItem(list, indices[2], &wrap) == 0,
                    "large address list search does not wrap to the first row");
            // Проверяем изменение последней строки и восстановление списка при отмене.
            const int last = indices[2];
            ListView_SetItemState(list, last, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            SendMessageW(dialog, WM_COMMAND, 171, 0);
            SendMessageW(dialog, WM_COMMAND, 171, 0);
            wchar_t edited[512]{};
            ListView_GetItemText(list, last, 0, edited, static_cast<int>(std::size(edited)));
            p.Check(edited == p.samples.back().Text(), "editing a distant address changed its value");
            SendMessageW(dialog, WM_COMMAND, 172, 0);
            p.Check(ListView_GetItemCount(list) == static_cast<int>(p.count - 1),
                    "cannot delete an address beyond the first 65535 rows");
            p.stage = 3;
            PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
        } else if (p.stage == 3 && dialog == p.rule) {
            p.stage = 4;
            PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
        } else if (p.stage == 4 && dialog == p.app) {
            p.stage = 5;
            KillTimer(nullptr, timer);
            PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
        }
    }
};

struct AddressMemoryDatabase {
    wchar_t path[MAX_PATH]{};
    ~AddressMemoryDatabase() { if (*path) DeleteFileW(path); }
};

} // namespace

void TestRuleAddressMemory(const std::wstring& databasePath) {
    const auto previous = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_LISTVIEW_CLASSES | ICC_LINK_CLASS | ICC_INTERNET_CLASSES};
    Require(InitCommonControlsEx(&controls) != FALSE, "cannot initialize address memory controls");
    AddressMemoryDatabase database;
    RuleStore store;
    if (!databasePath.empty()) {
        wchar_t directory[MAX_PATH]{};
        Require(GetTempPathW(MAX_PATH, directory) && GetTempFileNameW(directory, L"fxm", 0, database.path),
                "cannot create an isolated memory-test database");
        Require(CopyFileW(databasePath.c_str(), database.path, FALSE) != FALSE,
                "cannot copy the input database for memory testing");
        std::wstring error;
        Require(store.AttachDatabase(database.path, error), "cannot load the copied memory-test database");
        store.DetachDatabase();
    } else {
        Rule rule = Sample();
        rule.conds = CondProto | CondDirection | CondRemoteAddr;
        rule.remoteAddrs.reserve(454443);
        for (unsigned i = 0; i < 454443; ++i) {
            const uint8_t bytes[]{10, static_cast<uint8_t>(i >> 16),
                static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i)};
            rule.remoteAddrs.push_back({IpAddr::Raw4(bytes), 32});
        }
        const auto path = rule.appPath, name = rule.appName;
        std::vector<Rule> rules;
        rules.push_back(std::move(rule));
        store.ReplaceApp(path, name, std::move(rules));
    }
    AddressMemoryProbe probe;
    std::wstring path, name;
    uint64_t id = 0;
    {
        const auto rules = store.All();
        for (const auto& rule : rules) {
            if (rule.scope != RuleScope::App || rule.remoteAddrs.size() <= probe.count) continue;
            probe.count = rule.remoteAddrs.size();
            probe.samples = {rule.remoteAddrs.front(), rule.remoteAddrs[probe.count / 2], rule.remoteAddrs.back()};
            path = rule.appPath;
            name = rule.appName;
            id = rule.id;
        }
    }
    Require(probe.count >= 100000, "memory fixture does not contain a large address rule");
    probe.baseline = EditorPrivateBytes();
    AddressMemoryProbe::active = &probe;
    const auto timer = SetTimer(nullptr, 0, 25, AddressMemoryProbe::Tick);
    Require(timer != 0, "cannot start address memory probe");
    const bool accepted = AppRulesEditor::Run(nullptr, GetModuleHandleW(nullptr), store,
        path, name, false, false, false, 0, id);
    KillTimer(nullptr, timer);
    AddressMemoryProbe::active = nullptr;
    const size_t peak = std::max({probe.baseline, probe.appBytes, probe.ruleBytes, probe.addressBytes});
    const auto mib = [](size_t bytes) { return static_cast<double>(bytes) / (1024 * 1024); };
    std::cout << "Address editor memory (" << probe.count << " rows): baseline=" << mib(probe.baseline)
              << " MiB, application=" << mib(probe.appBytes) << " MiB, rule=" << mib(probe.ruleBytes)
              << " MiB, addresses=" << mib(probe.addressBytes) << " MiB, extra=" << mib(peak - probe.baseline)
              << " MiB\n";
    Require(probe.stage == 5 && !accepted, "memory probe did not cancel all nested editors");
    Rule actual;
    Require(store.Get(id, actual) && actual.remoteAddrs.size() == probe.count &&
            actual.remoteAddrs.front() == probe.samples[0] &&
            actual.remoteAddrs[probe.count / 2] == probe.samples[1] &&
            actual.remoteAddrs.back() == probe.samples[2], "cancelled editing changed the stored addresses");
    Require(probe.error.empty(), probe.error.c_str());
    Require(peak - probe.baseline < 64 * 1024 * 1024,
            "opening nested editors allocates more than 64 MiB for a large address rule");
    SetThreadDpiAwarenessContext(previous);
}
