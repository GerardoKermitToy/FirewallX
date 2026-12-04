// Окно создаётся в тестовом процессе: драйвер и служба не запускаются.
#include "DebugWindow.h"
#include "StringRes.h"

#include <commctrl.h>
#include <algorithm>
#include <vector>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

void Check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

std::wstring ItemText(HWND list, int row, int column) {
    wchar_t text[256]{};
    ListView_GetItemText(list, row, column, text, static_cast<int>(std::size(text)));
    return text;
}

std::wstring WindowText(HWND window) {
    const int length = GetWindowTextLengthW(window);
    std::wstring text(static_cast<size_t>(length) + 1, L'\0');
    GetWindowTextW(window, text.data(), length + 1);
    text.resize(static_cast<size_t>(length));
    return text;
}

void PumpMessages(HWND window) {
    MSG msg{};
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        if (!window || !IsDialogMessageW(window, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

void SelectTab(HWND window, HWND tabs, int index) {
    TabCtrl_SetCurSel(tabs, index);
    NMHDR changed{ tabs, static_cast<UINT_PTR>(GetDlgCtrlID(tabs)), TCN_SELCHANGE };
    SendMessageW(window, WM_NOTIFY, changed.idFrom, reinterpret_cast<LPARAM>(&changed));
}

void TestWfpLog(DebugWindow& window) {
    const HWND hwnd = window.hwnd();
    const HWND tabs = FindWindowExW(hwnd, nullptr, WC_TABCONTROLW, nullptr);
    const HWND list = FindWindowExW(hwnd, nullptr, WC_LISTVIEWW, nullptr);
    const HWND log = FindWindowExW(hwnd, nullptr, L"EDIT", nullptr);
    const HWND note = FindWindowExW(hwnd, nullptr, L"STATIC", nullptr);
    Check(tabs && log && TabCtrl_GetItemCount(tabs) == 2,
          "debug window does not have two tabs and a WFP log");
    const wchar_t* labels[] = { L"Common", L"WFP" };
    for (int i = 0; i < 2; ++i) {
        wchar_t label[32]{};
        TCITEMW item{};
        item.mask = TCIF_TEXT;
        item.pszText = label;
        item.cchTextMax = static_cast<int>(std::size(label));
        Check(TabCtrl_GetItem(tabs, i, &item) && std::wstring(label) == labels[i],
              "debug tab label was translated");
    }
    Check(TabCtrl_GetCurSel(tabs) == 0 && IsWindowVisible(list) &&
          IsWindowVisible(note) && !IsWindowVisible(log),
          "Common tab did not preserve the original diagnostics");
    const LONG_PTR style = GetWindowLongPtrW(log, GWL_STYLE);
    Check((style & (ES_READONLY | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL)) ==
          (ES_READONLY | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL) &&
          !(GetWindowLongPtrW(log, GWL_EXSTYLE) & WS_EX_LAYOUTRTL),
          "WFP log is not read-only, scrollable or left-to-right");

    // Память callback не обязана содержать ни NUL, ни перевод строки.
    const char first[] = { 'f', 'i', 'r', 's', 't' };
    const std::string second = "secondIGNORED Packet cache: ignored";
    std::thread reader([&] {
        DebugWindow::OnLogLine(5, first, static_cast<uint32_t>(std::size(first)));
        DebugWindow::OnLogLine(0, second.data(), 6);
    });
    reader.join();
    PumpMessages(hwnd);
    Check(WindowText(log) == L"first\r\nsecond\r\n",
          "WFP log ignored callback length, read past it, or lost line separators");
    SelectTab(hwnd, tabs, 1);
    Check(!IsWindowVisible(list) && !IsWindowVisible(note) && IsWindowVisible(log),
          "WFP tab overlaps the Common controls");

    const auto emit = [](const std::string& line, uint8_t level = 5) {
        DebugWindow::OnLogLine(level, line.data(), static_cast<uint32_t>(line.size()));
    };
    for (uint8_t level = 0; level < 8; ++level) emit("level " + std::to_string(level), level);
    emit("UTF-8: \xE2\x82\xAC");
    PumpMessages(hwnd);
    std::wstring expected = L"first\r\nsecond\r\n";
    for (int level = 0; level < 8; ++level)
        expected += L"level " + std::to_wstring(level) + L"\r\n";
    expected += L"UTF-8: €\r\n";
    Check(WindowText(log) == expected, "WFP log filtered severity levels or corrupted UTF-8");

    emit("stale queued line");
    const std::string packet = "[LOG ERROR] src\\device.rs:914 Packet cache: 1 entries";
    const std::string connection = "[LOG ERROR] src\\device.rs:915 Connection cache: IPv4 1 entries, IPv6 0 entries";
    emit(packet);
    emit(connection);
    PumpMessages(hwnd);
    Check(WindowText(log) == Utf8ToWide(packet + "\r\n" + connection + "\r\n"),
          "Packet cache line did not clear both displayed and queued old lines");
    emit("old tail");
    emit(packet);
    emit("intermediate line");
    emit(packet);
    emit("new tail");
    PumpMessages(hwnd);
    Check(WindowText(log) == Utf8ToWide(packet + "\r\nnew tail\r\n"),
          "multiple queued Packet cache lines did not retain only the latest block");
    SelectTab(hwnd, tabs, 0);
    Check(IsWindowVisible(list) && IsWindowVisible(note) && !IsWindowVisible(log),
          "Common tab did not restore its controls");
    const std::string large(70000, 'x');
    emit(large);
    PumpMessages(hwnd);
    expected = Utf8ToWide(packet + "\r\nnew tail\r\n" + large + "\r\n");
    Check(WindowText(log) == expected,
          "hidden WFP tab lost logs or truncated them at the default edit limit");
}

} // namespace

void TestDebugWindow() {
    const UiLang saved = CurrentUiLang();
    struct RestoreLanguage {
        UiLang lang;
        ~RestoreLanguage() { SetUiLang(lang); }
    } restore{saved};
    SetUiLang(UiLang::Arabic);

    DebugWindow window;
    size_t samples = 0, driverSamples = 0, wfpRequests = 0;
    uint64_t count = 3;
    DebugWindow::DriverMemory driverMemory{123456, 0};
    auto read = [&](DebugCounters::Snapshot& out) {
        ++samples;
        out.values[DebugCounters::FlowProcesses] = count;
        out.values[DebugCounters::FlowConnections] = 0;
        out.values[DebugCounters::FlowHiddenIdleUdp] = count - 1;
    };
    auto readDriverMemory = [&] {
        ++driverSamples;
        return driverMemory;
    };
    auto requestWfpStats = [&] { ++wfpRequests; };
    DebugWindow::OnLogLine(5, "closed", 6);
    Check(window.Show(nullptr, GetModuleHandleW(nullptr), read, readDriverMemory, requestWfpStats),
          "could not open debug window");
    const HWND first = window.hwnd();
    Check(first && samples == 1 && driverSamples == 1 && wfpRequests == 1,
          "debug window did not sample immediately");
    HWND list = FindWindowExW(first, nullptr, WC_LISTVIEWW, nullptr);
    constexpr int collectionOffset = 2;
    Check(list && ListView_GetItemCount(list) == DebugCounters::Count + collectionOffset,
          "debug window has the wrong row count");
    Check(ItemText(list, 0, 0) == L"WFP driver / pool memory (PMrs) / bytes" &&
          ItemText(list, 1, 0) == L"NDIS driver / pool memory (FwXn) / bytes" &&
          ItemText(list, 0, 1) == L"123456" && ItemText(list, 1, 1) == L"0",
          "driver memory labels or initial values are incorrect");
    Check(ItemText(list, collectionOffset + DebugCounters::FlowNdisConnections, 0) == L"FlowStore / FirewallXNdisFilter: connections",
          "NDIS diagnostic label is not English");
    Check(ItemText(list, collectionOffset + DebugCounters::FlowHiddenIdleUdp, 0) ==
              L"FlowStore / hidden idle UDP records" &&
          ItemText(list, collectionOffset + DebugCounters::FlowHiddenIdleUdp, 1) == L"2",
          "idle UDP diagnostic label or count is incorrect");
    Check(ItemText(list, collectionOffset + DebugCounters::RuleInterfaceCandidates, 0) ==
              L"RuleStore / interface rule candidates",
          "interface rule diagnostic label is not English");
    std::vector<std::wstring> labels;
    for (int row = 0; row < ListView_GetItemCount(list); ++row) {
        labels.push_back(ItemText(list, row, 0));
        Check(!labels.back().empty() && std::all_of(labels.back().begin(), labels.back().end(),
                  [](wchar_t ch) { return static_cast<unsigned>(ch) < 128; }),
              "debug window contains a non-English diagnostic label");
    }
    Check(ItemText(list, collectionOffset + DebugCounters::FlowProcesses, 1) == L"3" &&
          ItemText(list, collectionOffset + DebugCounters::FlowConnections, 1) == L"0" &&
          ItemText(list, collectionOffset + DebugCounters::PendingGroups, 1) == L"Busy",
          "debug window confused zero, unavailable and nonzero counts");
    Check(!(GetWindowLongPtrW(first, GWL_EXSTYLE) & WS_EX_LAYOUTRTL),
          "English debug window inherited RTL layout");
    wchar_t title[64]{}, close[64]{}, columnText[64]{};
    GetWindowTextW(first, title, static_cast<int>(std::size(title)));
    GetDlgItemTextW(first, IDCANCEL, close, static_cast<int>(std::size(close)));
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT;
    column.pszText = columnText;
    column.cchTextMax = static_cast<int>(std::size(columnText));
    ListView_GetColumn(list, 0, &column);
    Check(std::wstring(title) == L"Debug" && std::wstring(close) == L"Close" &&
          std::wstring(columnText) == L"Collection", "debug window text was translated");

    Check(WindowText(FindWindowExW(first, nullptr, L"EDIT", nullptr)).empty(),
          "closed debug window retained a log line");
    TestWfpLog(window);
    const size_t beforeShow = samples, beforeWfpShow = wfpRequests;
    Check(window.Show(nullptr, GetModuleHandleW(nullptr), read, readDriverMemory, requestWfpStats) &&
          window.hwnd() == first && samples == beforeShow && driverSamples == 1 &&
          wfpRequests == beforeWfpShow,
          "debug window was opened twice");
    count = 7;
    // Проверяется настоящий секундный WM_TIMER, а не прямой вызов обновления.
    const size_t beforeTimer = samples;
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (samples == beforeTimer && GetTickCount64() < deadline) {
        MsgWaitForMultipleObjectsEx(0, nullptr, 50, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        PumpMessages(window.hwnd());
    }
    Check(samples > beforeTimer && wfpRequests == samples &&
          ItemText(list, collectionOffset + DebugCounters::FlowProcesses, 1) == L"7" &&
          ItemText(list, collectionOffset + DebugCounters::FlowHiddenIdleUdp, 1) == L"6" &&
          driverSamples == 1, "second timer did not refresh collections and WFP statistics");
    driverMemory = {0, std::nullopt};
    const size_t collectionSamples = samples, beforeDriverWfp = wfpRequests;
    SendMessageW(first, WM_TIMER, 2, 0);
    Check(driverSamples == 2 && samples == collectionSamples && wfpRequests == beforeDriverWfp &&
          ItemText(list, 0, 1) == L"0" && ItemText(list, 1, 1) == L"Unavailable",
          "driver timer did not refresh zero and unavailable values independently");
    SetUiLang(UiLang::Russian);
    SendMessageW(first, WM_TIMER, 1, 0);
    Check(ItemText(list, collectionOffset + DebugCounters::PendingGroups, 1) == L"Busy" &&
          ItemText(list, 0, 0) == L"WFP driver / pool memory (PMrs) / bytes" &&
          ItemText(list, 1, 1) == L"Unavailable",
          "language change translated the debug window");
    const HWND tabs = FindWindowExW(first, nullptr, WC_TABCONTROLW, nullptr);
    SelectTab(first, tabs, 1);
    const size_t beforeWfpTimer = wfpRequests;
    SendMessageW(first, WM_TIMER, 1, 0);
    Check(wfpRequests == beforeWfpTimer + 1, "WFP tab stopped the memory-statistics timer");
    DebugWindow::OnLogLine(5, "not yet displayed", 17);
    SendMessageW(first, WM_COMMAND, IDCANCEL, 0);
    Check(!window.hwnd() && !IsWindow(first), "debug window did not close");
    const size_t requestsWhenClosed = wfpRequests, samplesWhenClosed = samples;
    DebugWindow::OnLogLine(5, nullptr, UINT32_MAX);
    DebugWindow::OnLogLine(5, "closed again", 12);
    SendMessageW(first, WM_TIMER, 1, 0);
    PumpMessages(nullptr);
    Check(wfpRequests == requestsWhenClosed && samples == samplesWhenClosed,
          "closed debug window continued polling the driver");
    driverMemory = {999, 888};
    Check(window.Show(nullptr, GetModuleHandleW(nullptr), read, readDriverMemory, requestWfpStats),
          "debug window did not reopen");
    list = FindWindowExW(window.hwnd(), nullptr, WC_LISTVIEWW, nullptr);
    Check(wfpRequests == requestsWhenClosed + 1 &&
          WindowText(FindWindowExW(window.hwnd(), nullptr, L"EDIT", nullptr)).empty() &&
          TabCtrl_GetCurSel(FindWindowExW(window.hwnd(), nullptr, WC_TABCONTROLW, nullptr)) == 0 &&
          driverSamples == 3 && ItemText(list, 0, 1) == L"999" && ItemText(list, 1, 1) == L"888" &&
          ItemText(list, collectionOffset + DebugCounters::FlowProcesses, 1) == L"7",
          "reopened debug window retained stale values");
    Check(ItemText(list, collectionOffset + DebugCounters::FlowNdisConnections, 0) == L"FlowStore / FirewallXNdisFilter: connections",
          "reopened debug window translated a diagnostic label");
    for (size_t row = 0; row < labels.size(); ++row)
        Check(ItemText(list, static_cast<int>(row), 0) == labels[row],
              "UI language changed a debug window label");
    window.Close();
    Check(!window.hwnd(), "reopened debug window did not close");

    // Проверяется и настоящий системный запрос без подставного источника.
    Check(window.Show(nullptr, GetModuleHandleW(nullptr), read), "could not open real driver diagnostics");
    list = FindWindowExW(window.hwnd(), nullptr, WC_LISTVIEWW, nullptr);
    const auto validMemory = [](const std::wstring& text) {
        return text == L"Unavailable" ||
               (!text.empty() && text.find_first_not_of(L"0123456789") == std::wstring::npos);
    };
    Check(validMemory(ItemText(list, 0, 1)) && validMemory(ItemText(list, 1, 1)),
          "real driver diagnostics returned invalid values");
    std::wcout << L"driver pool: PMrs=" << ItemText(list, 0, 1)
               << L" FwXn=" << ItemText(list, 1, 1) << L" bytes\n";
    window.Close();
    std::cout << "debug window: English tabs, WFP log, callback length, timers, driver pool, close and reopen passed\n";
}
