// Проверяется настоящий оконный код без App::Init: драйвер, служба и база
// пользователя не запускаются. Меняются только окна внутри процесса теста.
#include "../Common.h"
#include "../RuleDb.h"
#include "geoip_fixture.h"

namespace {
HWND clipboardProbe = nullptr;
bool probeClipboard = false;
bool clipboardOpen = false;
std::wstring clipboardText;

BOOL TestOpenClipboard(HWND owner) {
    if (!probeClipboard) return OpenClipboard(owner);
    clipboardProbe = owner;
    clipboardOpen = true;
    return TRUE;
}

BOOL TestEmptyClipboard() {
    if (!probeClipboard) return EmptyClipboard();
    clipboardText.clear();
    return clipboardOpen;
}

HANDLE TestSetClipboardData(UINT format, HANDLE data) {
    if (!probeClipboard) return SetClipboardData(format, data);
    if (!clipboardOpen || format != CF_UNICODETEXT) return nullptr;
    const auto* text = static_cast<const wchar_t*>(GlobalLock(data));
    if (!text) return nullptr;
    clipboardText = text;
    GlobalUnlock(data);
    GlobalFree(data);
    return reinterpret_cast<HANDLE>(1);
}

BOOL TestCloseClipboard() {
    if (!probeClipboard) return CloseClipboard();
    clipboardOpen = false;
    return TRUE;
}
}

// Не изменяем настоящий буфер обмена пользователя при проверке сочетания.
#define OpenClipboard TestOpenClipboard
#define EmptyClipboard TestEmptyClipboard
#define SetClipboardData TestSetClipboardData
#define CloseClipboard TestCloseClipboard
#include "../main.cpp"
#undef CloseClipboard
#undef SetClipboardData
#undef EmptyClipboard
#undef OpenClipboard

#include <initializer_list>
#include <future>
#include <shlobj.h>

void TestDebugWindow();
void TestSettingsNdis();
#include <iostream>
#include <stdexcept>

namespace {
void CheckTray(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

struct InstructionDialogProbe {
    std::wstring expected;
    bool checked = false;
    bool correct = false;
};

InstructionDialogProbe* instructionProbe = nullptr;

LRESULT CALLBACK CheckInstructionDialog(int code, WPARAM wp, LPARAM lp) {
    const auto* event = reinterpret_cast<const CWPSTRUCT*>(lp);
    if (code < 0 || event->message != WM_SHOWWINDOW || !event->wParam ||
        event->hwnd != Ui::ModalWindow())
        return CallNextHookEx(nullptr, code, wp, lp);
    const HWND dialog = event->hwnd;
    const HWND edit = GetDlgItem(dialog, 101);
    const HWND close = GetDlgItem(dialog, IDOK);
    const LONG_PTR style = edit ? GetWindowLongPtrW(edit, GWL_STYLE) : 0;
    const LONG_PTR exStyle = edit ? GetWindowLongPtrW(edit, GWL_EXSTYLE) : 0;
    const int length = edit ? GetWindowTextLengthW(edit) : 0;
    std::wstring actual(static_cast<size_t>(length) + 1, L'\0');
    if (edit) GetWindowTextW(edit, actual.data(), length + 1);
    actual.resize(static_cast<size_t>(length));
    instructionProbe->checked = true;
    instructionProbe->correct = edit && close &&
        (style & (ES_MULTILINE | ES_READONLY | WS_VSCROLL)) ==
            (ES_MULTILINE | ES_READONLY | WS_VSCROLL) &&
        !(exStyle & (WS_EX_LAYOUTRTL | WS_EX_RTLREADING | WS_EX_RIGHT)) &&
        actual == instructionProbe->expected;
    PostMessageW(dialog, WM_COMMAND, MAKEWPARAM(IDOK, BN_CLICKED),
                 reinterpret_cast<LPARAM>(close));
    return CallNextHookEx(nullptr, code, wp, lp);
}

void TestInstructionDialog(const std::wstring& text) {
    InstructionDialogProbe probe;
    probe.expected = text;
    instructionProbe = &probe;
    SetUiLang(UiLang::Arabic);
    const HHOOK hook = SetWindowsHookExW(WH_CALLWNDPROC, CheckInstructionDialog,
                                         nullptr, GetCurrentThreadId());
    CheckTray(hook != nullptr, "could not observe instruction dialog");
    InstructionDialog dialog(probe.expected);
    dialog.Run(nullptr, GetModuleHandleW(nullptr), L"test", 600, 400);
    UnhookWindowsHookEx(hook);
    instructionProbe = nullptr;
    SetUiLang(UiLang::English);
    CheckTray(probe.checked && probe.correct,
              "instruction dialog lost text, scrolling, read-only or left-to-right layout");
}
} // namespace

struct StorageTestAccess {
    template<class Read>
    static void CheckDebugBusy(std::mutex& mutex, Read read) {
        std::unique_lock hold(mutex);
        auto future = std::async(std::launch::async, [&] {
            DebugCounters::Snapshot sample;
            read(sample);
            return sample;
        });
        const bool ready = future.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
        hold.unlock();
        const auto sample = future.get();
        CheckTray(ready, "diagnostics waited for a busy collection");
        for (const auto& value : sample.values)
            CheckTray(!value, "busy collection returned a fabricated zero");
    }

    static void TestTrafficGroupRows() {
        const auto host = TrafficGroupKey::Host(1000);
        const auto guest = TrafficGroupKey::Ndis(1000);
        CheckTray(host != guest && host.pid() == 1000 && guest.pid() == 0,
                  "interface index was interpreted as a host PID");
        TreeList tree;
        tree.rows_.resize(3);
        tree.rows_[0].isGroup = true;
        tree.rows_[0].key.group = host;
        tree.rows_[1].isGroup = true;
        tree.rows_[1].key.group = guest;
        tree.rows_[2].key.group = guest;
        tree.rows_[2].groupRow = 0;
        CheckTray(tree.GroupRowOf(2) == 1 && !tree.ProcessRow(tree.rows_[2]).isGroup,
                  "interface child attached to a host with the same numeric ID");
        tree.rows_[2].groupRow = 1;
        CheckTray(&tree.ProcessRow(tree.rows_[2]) == &tree.rows_[1],
                  "interface child did not resolve its own group");
        tree.rows_[1].col[ColProcess] = L"Test interface";
        CheckTray(tree.BuildTip(2).find(L"PID:") == std::wstring::npos,
                  "interface tooltip displayed its index as a PID");
        ProcItem hostProcess, guestProcess;
        hostProcess.group = host;
        guestProcess.group = guest;
        CheckTray(MakeRowKey(hostProcess, nullptr) != MakeRowKey(guestProcess, nullptr) &&
                  ProcIdentity(host, false) != ProcIdentity(guest, false) &&
                  ProcIdentity(guest, false) != ProcIdentity(guest, true),
                  "selection or expansion identity merged different sources");
        guestProcess.group = TrafficGroupKey::Ndis(0);
        CheckTray(MakeRowKey(guestProcess, nullptr).valid(), "interface zero has an invalid row key");
        ProcessCache cache;
        FillProcessDisplay(guestProcess, cache);
        DebugCounters::Snapshot debug;
        cache.ReadDebugCounters(debug);
        CheckTray(!guestProcess.pathInfo && !guestProcess.hostedServices && guestProcess.icon &&
                  debug.values[DebugCounters::CachedProcesses] == 0 &&
                  guestProcess.name == InterfaceDisplayName(0),
                  "interface display resolved or cached a fictitious process");
    }

    static void TestParentTooltip() {
        auto& table = pmkext::ProcessTable::Instance();
        table.clear();
        const DWORD pid = GetCurrentProcessId();
        constexpr DWORD child = MAXDWORD;
        const pmkext::ProcessCreated events[]{{child, pid}, {pid, pid}};
        table.applyCreated(events, static_cast<uint32_t>(std::size(events)));
        pmkext::ProcessInfo parent;
        CheckTray(table.find(pid, parent) && parent.path && !parent.path->empty(),
                  "could not resolve the test parent's path");
        const std::wstring name = parent.path->substr(parent.path->find_last_of(L"\\/") + 1);
        const std::wstring suffix = name + L" (" + std::to_wstring(pid) + L")";
        TreeList tree;
        tree.rows_.resize(2);
        auto& process = tree.rows_[0];
        process.isGroup = true;
        process.key.group = TrafficGroupKey::Host(child);
        process.col[ColProcess] = L"CHILD.EXE";
        process.path = LR"(C:\apps\child.exe)";
        process.col[ColReason] = L"reason";
        auto& connection = tree.rows_[1];
        connection.key.group = process.key.group;
        connection.groupRow = 0;
        connection.col[ColProcess] = L"Test service";
        connection.tlsDomainLabel = std::make_shared<const std::wstring>(L"[example.test]");
        const std::wstring common = L"\n" + process.path + L"\nPID: " + std::to_wstring(child);
        CheckTray(tree.BuildTip(0) == L"CHILD.EXE" + common + L"\nParent: " + suffix + L"\nreason" &&
                  tree.BuildTip(1) == L"Test service [example.test]" + common + L"\nParent: " + suffix,
                  "process or connection tooltip lost the name (PID) parent format");
        size_t languageCount = 0;
        const UiLangInfo* languages = UiLangs(languageCount);
        for (size_t i = 0; i < languageCount; ++i) {
            SetUiLang(languages[i].lang);
            const std::wstring line = LoadStringResFmt(IDS_TIP_PARENT_FMT, name.c_str(), uint64_t{pid});
            CheckTray(line.ends_with(suffix) && tree.BuildTip(1).ends_with(L"\n" + line) &&
                      !LoadStringResFmt(IDS_TIP_PARENT_PID_FMT, uint64_t{pid}).empty(),
                      "localized parent tooltip lost its name or PID");
        }
        SetUiLang(UiLang::Russian);
        CheckTray(tree.BuildTip(1).ends_with(L"\nРодитель: " + suffix),
                  "Russian parent tooltip translation is incorrect");
        SetUiLang(UiLang::English);
        const pmkext::ProcessTerminated exited{pid};
        table.applyTerminated(&exited, 1);
        CheckTray(tree.BuildTip(1).ends_with(L"\nParent: " + suffix),
                  "tooltip lost the name of a terminated parent");
        process.key.ownerAmbiguous = connection.key.ownerAmbiguous = true;
        CheckTray(tree.BuildTip(0).find(L"Parent:") == std::wstring::npos &&
                  tree.BuildTip(1).find(L"Parent:") == std::wstring::npos,
                  "ambiguous owner displayed a parent process");
        process.key.ownerAmbiguous = connection.key.ownerAmbiguous = false;
        table.clear();
        const pmkext::ProcessCreated missing{child, 1234};
        table.applyCreated(&missing, 1);
        CheckTray(tree.BuildTip(1).ends_with(L"\nParent: unknown (1234)"),
                  "unknown parent name lost its known PID");
        table.clear();
        CheckTray(tree.BuildTip(1).find(L"Parent:") == std::wstring::npos,
                  "missing process displayed a fabricated parent");
        const pmkext::ProcessCreated noParent{child, 0};
        table.applyCreated(&noParent, 1);
        CheckTray(tree.BuildTip(1).find(L"Parent:") == std::wstring::npos,
                  "PID zero was displayed as a parent process");
        table.clear();
        std::cout << "parent tooltip: process, connection, format, translations, exit and missing paths passed\n";
    }

    static POINT ProcessExpanderPoint(const TreeList& tree, int index) {
        RECT cell{};
        CheckTray(ListView_GetSubItemRect(tree.hwnd_, index, 0, LVIR_BOUNDS, &cell),
                  "nested process has no first-column rectangle");
        return {cell.left + tree.TreeIndent(tree.rows_[static_cast<size_t>(index)],
                    ListView_GetColumnWidth(tree.hwnd_, ColProcess)) +
                    tree.Scaled(2) + tree.GlyphCell() / 2,
                (cell.top + cell.bottom) / 2};
    }

    static void TestProcessTreeMetrics(TreeList& tree, int index, UINT dpi) {
        tree.dpi_ = dpi;
        tree.ApplyStyle();
        tree.RecomputeFirstColumnIdeal();
        const auto& row = tree.rows_[static_cast<size_t>(index)];
        const int width = ListView_GetColumnWidth(tree.hwnd_, ColProcess);
        CheckTray(row.depth == 2 && tree.TreeIndent(row, width) <= 2 * tree.GlyphCell() &&
                  tree.col0Ideal_ >= row.depth * tree.GlyphCell() + tree.TextLeft(true) +
                      tree.MeasureText(row.col[ColProcess], true),
                  "tree indentation or first-column autosizing ignored DPI and depth");
        RECT client{}, cell{};
        GetClientRect(tree.hwnd_, &client);
        CheckTray(ListView_GetSubItemRect(tree.hwnd_, index, 0, LVIR_BOUNDS, &cell),
                  "nested process has no drawing rectangle");
        HDC screen = GetDC(tree.hwnd_);
        HDC dc = CreateCompatibleDC(screen);
        HBITMAP bitmap = CreateCompatibleBitmap(screen, client.right, client.bottom);
        ReleaseDC(tree.hwnd_, screen);
        CheckTray(dc && bitmap, "cannot create process tree drawing surface");
        const HGDIOBJ old = SelectObject(dc, bitmap);
        FillRect(dc, &client, GetSysColorBrush(COLOR_WINDOW));
        tree.paintCol0W_ = ListView_GetColumnWidth(tree.hwnd_, 0);
        tree.paintThemed_ = IsAppThemed() != FALSE;
        NMLVCUSTOMDRAW draw{};
        draw.nmcd.hdc = dc;
        draw.nmcd.dwItemSpec = static_cast<DWORD_PTR>(index);
        tree.PaintFirstColumn(&draw);
        const auto& parent = tree.rows_[static_cast<size_t>(row.parentRow)];
        const int x = cell.left + tree.TreeIndent(parent, width) + tree.Scaled(2) + tree.GlyphCell() / 2;
        const COLORREF guide = GetPixel(dc, x, cell.top + 1);
        LOGBRUSH brush{};
        GetObjectW(tree.brGuide_, sizeof(brush), &brush);
        SelectObject(dc, old);
        DeleteObject(bitmap);
        DeleteDC(dc);
        CheckTray(guide == brush.lbColor, "nested process guide was not painted in the existing palette");
    }

    static void TestDeepProcessInteraction(TreeList& tree) {
        const auto savedRows = tree.rows();
        const auto savedToggle = tree.onToggle;
        const ListSkin savedSkin = tree.skin();
        const UiLang savedLanguage = CurrentUiLang();
        const UINT savedDpi = tree.dpi_;
        for (UiLang language : {UiLang::English, UiLang::Arabic}) {
            SetUiLang(language);
            tree.ApplyColumns();
            for (ListSkin skin : {ListSkin::Classic, ListSkin::Modern}) {
                tree.SetSkin(skin);
                for (UINT dpi : {96u, 144u, 192u}) {
                    tree.dpi_ = dpi;
                    tree.ApplyStyle();
                    std::vector<TreeList::Row> rows(1);
                    rows[0].isGroup = true;
                    rows[0].key.group = 62000;
                    rows[0].depth = 100000;
                    rows[0].col[ColProcess] = L"deep-process.exe";
                    rows[0].icon = savedRows.front().icon;
                    tree.SetRows(std::move(rows));
                    const int width = ListView_GetColumnWidth(tree.hwnd_, ColProcess);
                    const int indent = tree.TreeIndent(tree.rows_[0], width);
                    CheckTray(indent + std::max(tree.TextLeft(true), tree.TextLeft(false)) +
                                  tree.Scaled(64) <= width,
                              "deep process has no space for its expander, icon and name");
                    const POINT point = ProcessExpanderPoint(tree, 0);
                    CheckTray(tree.HitExpander(0, point), "visible deep expander cannot be clicked");
                    int toggles = 0;
                    tree.onToggle = [&](int) { ++toggles; };
                    NMITEMACTIVATE click{};
                    click.hdr = {tree.hwnd_, kListId, NM_CLICK};
                    click.iItem = 0;
                    click.iSubItem = ColProcess;
                    click.ptAction = point;
                    LRESULT result = 0;
                    tree.OnNotify(&click.hdr, result);
                    CheckTray(toggles == 1, "deep process did not toggle at its drawn expander");
                    // Отступ без ограничения попадал бы в соседнюю колонку PID.
                    tree.rows_[0].depth = width / tree.GlyphCell() + 1;
                    RECT cell{};
                    CheckTray(ListView_GetSubItemRect(tree.hwnd_, 0, ColProcess, LVIR_BOUNDS, &cell),
                              "deep process has no row rectangle");
                    click.iSubItem = ColPid;
                    click.ptAction.x = cell.left + tree.rows_[0].depth * tree.GlyphCell() +
                        tree.Scaled(2) + tree.GlyphCell() / 2;
                    tree.OnNotify(&click.hdr, result);
                    CheckTray(toggles == 1, "PID click toggled an invisible deep expander");
                    tree.rows_[0].depth = 100000;
                    RECT client{};
                    GetClientRect(tree.hwnd_, &client);
                    HDC screen = GetDC(tree.hwnd_);
                    HDC dc = CreateCompatibleDC(screen);
                    HBITMAP bitmap = CreateCompatibleBitmap(screen, client.right, client.bottom);
                    ReleaseDC(tree.hwnd_, screen);
                    CheckTray(dc && bitmap, "cannot create deep process drawing surface");
                    const HGDIOBJ old = SelectObject(dc, bitmap);
                    const COLORREF background = GetSysColor(COLOR_WINDOW);
                    FillRect(dc, &client, GetSysColorBrush(COLOR_WINDOW));
                    tree.paintCol0W_ = width;
                    NMLVCUSTOMDRAW draw{};
                    draw.nmcd.hdc = dc;
                    tree.PaintFirstColumn(&draw);
                    const int boxLeft = cell.left + indent + tree.Scaled(2) +
                        (tree.GlyphCell() - tree.BoxSize()) / 2;
                    const COLORREF boxPixel = GetPixel(dc, boxLeft, point.y);
                    bool textPainted = false;
                    for (int y = cell.top; y < cell.bottom && !textPainted; ++y)
                        for (int x = cell.left + indent + tree.TextLeft(true); x < cell.left + width; ++x) {
                            const COLORREF pixel = GetPixel(dc, x, y);
                            if (pixel != background && pixel != CLR_INVALID) { textPainted = true; break; }
                        }
                    SelectObject(dc, old);
                    DeleteObject(bitmap);
                    DeleteDC(dc);
                    CheckTray(boxPixel != background && boxPixel != CLR_INVALID && textPainted,
                              "deep process expander or name was clipped out of the process column");
                }
            }
        }
        std::vector<TreeList::Row> navigation(80);
        for (size_t i = 0; i < navigation.size(); ++i) {
            auto& row = navigation[i];
            row.isGroup = true;
            row.expanded = i + 1 < navigation.size();
            row.parentRow = static_cast<int>(i) - 1;
            row.depth = static_cast<int>(i);
            row.key.group = TrafficGroupKey::Host(static_cast<DWORD>(63000 + i));
            row.col[ColProcess] = L"navigation.exe";
        }
        tree.onToggle = [](int) {};
        tree.SetRows(std::move(navigation));
        tree.Select(0);
        ListView_EnsureVisible(tree.hwnd_, 0, FALSE);
        NMLVKEYDOWN key{};
        key.hdr = {tree.hwnd_, kListId, LVN_KEYDOWN};
        key.wVKey = VK_ADD;
        LRESULT result = 0;
        const auto checkVisible = [&](int expected) {
            const int top = ListView_GetTopIndex(tree.hwnd_);
            const int page = ListView_GetCountPerPage(tree.hwnd_);
            CheckTray(tree.Selected() == expected && expected >= top && expected < top + page,
                      "keyboard tree navigation left the selection outside the visible page");
        };
        for (int i = 1; i < 80; ++i) {
            tree.OnNotify(&key.hdr, result);
            checkVisible(i);
        }
        auto collapsed = tree.rows();
        for (auto& row : collapsed) row.expanded = false;
        tree.SetRows(std::move(collapsed));
        key.wVKey = VK_SUBTRACT;
        for (int i = 78; i >= 0; --i) {
            tree.OnNotify(&key.hdr, result);
            checkVisible(i);
        }
        auto connections = tree.rows();
        for (size_t i = 1; i < connections.size(); ++i) {
            connections[i].isGroup = false;
            connections[i].key.group = connections[0].key.group;
            connections[i].key.proto = 0;
            connections[i].key.generation = i;
            connections[i].parentRow = -1;
            connections[i].groupRow = 0;
        }
        tree.SetRows(std::move(connections));
        tree.Select(79);
        ListView_EnsureVisible(tree.hwnd_, 79, FALSE);
        tree.OnNotify(&key.hdr, result);
        checkVisible(0);

        SetUiLang(savedLanguage);
        tree.ApplyColumns();
        tree.SetSkin(savedSkin);
        tree.dpi_ = savedDpi;
        tree.ApplyStyle();
        tree.onToggle = savedToggle;
        tree.SetRows(std::vector<TreeList::Row>(savedRows));
    }

    static void TestReasonTip(TreeList& tree, int index) {
        auto& reason = tree.rows_[static_cast<size_t>(index)].col[ColReason];
        const std::wstring saved = reason;
        reason.clear();
        CheckTray(tree.BuildTip(index, ColReason).empty(), "empty reason has a tooltip");
        for (int i = 0; i < 12; ++i)
            reason += L"Полный текст причины блокировки соединения по правилу. ";
        CheckTray(tree.BuildTip(index, ColReason) == reason, "reason tooltip truncated or changed the text");
        RECT cell{};
        CheckTray(ListView_GetSubItemRect(tree.hwnd_, index, ColReason, LVIR_BOUNDS, &cell),
                  "reason has no cell rectangle");
        const POINT over{(cell.left + cell.right) / 2, (cell.top + cell.bottom) / 2};
        int sub = -1;
        CheckTray(tree.HitRowForTip(over, sub) == index && sub == ColReason,
                  "reason column does not accept hover");
        tree.OnMouseMove(over);
        CheckTray(tree.pendRow_ == index && tree.pendSubItem_ == ColReason,
                  "reason hover did not schedule the existing tooltip");
        tree.HideTip();
        CheckTray(SendMessageW(tree.tip_, TTM_GETMAXTIPWIDTH, 0, 0) > 0,
                  "reason tooltip has no word wrapping width");
        tree.PositionTip(over);
        const auto tipSize = [&](const std::wstring& text) {
            tree.SetTipText(text);
            auto tool = tree.TipInfo();
            // Скрытая подсказка возвращает размер пустого текста: сначала показываем её.
            SendMessageW(tree.tip_, TTM_TRACKACTIVATE, TRUE, reinterpret_cast<LPARAM>(&tool));
            const auto size = SendMessageW(tree.tip_, TTM_GETBUBBLESIZE, 0, reinterpret_cast<LPARAM>(&tool));
            SendMessageW(tree.tip_, TTM_TRACKACTIVATE, FALSE, reinterpret_cast<LPARAM>(&tool));
            return size;
        };
        const auto shortSize = tipSize(L"Short reason");
        const auto longSize = tipSize(reason);
        CheckTray(HIWORD(shortSize) > 0 && HIWORD(longSize) > HIWORD(shortSize),
                  "long reason tooltip did not wrap onto multiple lines");
        tree.tipRow_ = index;
        tree.tipSubItem_ = ColReason;
        tree.tipVisible_ = true;
        tree.SetTipText(reason);
        auto tool = tree.TipInfo();
        SendMessageW(tree.tip_, TTM_TRACKACTIVATE, TRUE, reinterpret_cast<LPARAM>(&tool));
        auto incoming = tree.rows();
        incoming[static_cast<size_t>(index)].col[ColReason] = L"Updated connection status";
        tree.SetRows(std::move(incoming));
        wchar_t actual[256]{};
        tool.lpszText = actual;
        SendMessageW(tree.tip_, TTM_GETTEXTW, std::size(actual), reinterpret_cast<LPARAM>(&tool));
        CheckTray(tree.tipVisible_ && tree.tipText_ == L"Updated connection status" &&
                  std::wstring(actual) == tree.tipText_,
                  "open reason tooltip retained the previous connection status");
        incoming = tree.rows();
        tree.SetRows(std::move(incoming));
        CheckTray(tree.tipVisible_ && tree.tipText_ == L"Updated connection status",
                  "unchanged reason update hid the tooltip");
        incoming = tree.rows();
        incoming[static_cast<size_t>(index)].col[ColReason].clear();
        tree.SetRows(std::move(incoming));
        CheckTray(!tree.tipVisible_, "empty reason retained an open tooltip");
        tree.SetTipText(L"");
        tree.rows_[static_cast<size_t>(index)].col[ColReason] = saved;
    }

    static void SetFlagTestDpi(TreeList& tree, UINT dpi) {
        tree.dpi_ = dpi;
        tree.ApplyStyle();
        CheckTray(tree.rows_[1].countryFlag &&
                  tree.rows_[1].countryFlag->size() == MulDiv(16, static_cast<int>(dpi), 96),
                  "country flag was not reloaded for the new DPI");
    }

    static void TestCountryFlag(TreeList& tree, int index,
                                std::wstring_view details = L"AS13335\nCloudflare, Inc.") {
        const auto& row = tree.rows_[static_cast<size_t>(index)];
        RECT cell{}, flag{}, client{};
        CheckTray(row.countryFlag && tree.CountryFlagRect(index, flag) &&
                  ListView_GetSubItemRect(tree.hwnd_, index, ColRemote, LVIR_BOUNDS, &cell),
                  "visible GeoIP flag has no cell rectangle");
        const bool rtl = (GetWindowLongPtrW(tree.hwnd_, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0;
        CheckTray(rtl ? flag.left == cell.left + tree.Scaled(6)
                      : flag.right == cell.right - tree.Scaled(6),
                  "country flag is not aligned with the physical right edge");
        POINT over{(flag.left + flag.right) / 2, (flag.top + flag.bottom) / 2};
        POINT address{rtl ? cell.right - tree.Scaled(8) : cell.left + tree.Scaled(8), over.y};
        int sub = -1;
        CheckTray(tree.HitRowForTip(over, sub) == index && sub == ColRemote,
                  "country flag does not accept hover");
        CheckTray(tree.HitRowForTip(address, sub) == -1,
                  "address text incorrectly activates the country tooltip");
        CheckTray(tree.BuildTip(index, ColRemote) == details,
                  "country tooltip lost ASN, organization or organization commas");
        tree.OnMouseMove(over);
        CheckTray(tree.pendRow_ == index && tree.pendSubItem_ == ColRemote,
                  "flag hover did not schedule the existing tooltip");
        tree.OnMouseMove(address);
        CheckTray(tree.pendRow_ == -1, "leaving the flag retained a pending tooltip");

        GetClientRect(tree.hwnd_, &client);
        HDC screen = GetDC(tree.hwnd_);
        HDC dc = CreateCompatibleDC(screen);
        HBITMAP bitmap = CreateCompatibleBitmap(screen, client.right, client.bottom);
        ReleaseDC(tree.hwnd_, screen);
        CheckTray(dc && bitmap, "cannot create country flag drawing surface");
        struct Cleanup {
            HDC dc;
            HBITMAP bitmap;
            HGDIOBJ old;
            ~Cleanup() { SelectObject(dc, old); DeleteObject(bitmap); DeleteDC(dc); }
        } cleanup{dc, bitmap, SelectObject(dc, bitmap)};
        SetLayout(dc, 0); // Растровую поверхность проверяем в физических координатах.
        HBRUSH background = CreateSolidBrush(RGB(255, 0, 255));
        FillRect(dc, &client, background);
        DeleteObject(background);
        NMLVCUSTOMDRAW draw{};
        draw.nmcd.hdc = dc;
        draw.nmcd.hdr.hwndFrom = tree.hwnd_;
        draw.nmcd.hdr.code = NM_CUSTOMDRAW;
        draw.nmcd.dwItemSpec = static_cast<DWORD_PTR>(index);
        draw.nmcd.dwDrawStage = CDDS_ITEMPREPAINT | CDDS_SUBITEM;
        draw.iSubItem = ColRemote;
        LRESULT result = 0;
        CheckTray(tree.OnNotify(&draw.nmcd.hdr, result) && (result & CDRF_NOTIFYPOSTPAINT),
                  "remote column did not request flag painting");
        draw.nmcd.dwDrawStage = CDDS_ITEMPOSTPAINT | CDDS_SUBITEM;
        CheckTray(tree.OnNotify(&draw.nmcd.hdr, result), "flag custom draw was not handled");
        if (rtl) {
            const LONG left = client.right - flag.right;
            flag.right = client.right - flag.left;
            flag.left = left;
        }
        const COLORREF pixel = GetPixel(dc, (flag.left + flag.right) / 2, (flag.top + flag.bottom) / 2);
        if (pixel == RGB(255, 0, 255) || pixel == CLR_INVALID)
            std::cerr << "flag paint: rtl=" << rtl << ", dpi=" << tree.dpi_
                      << ", skin=" << static_cast<int>(tree.skin_) << ", cell="
                      << cell.left << ',' << cell.right << ", flag=" << flag.left << ',' << flag.right
                      << ", client=" << client.right << 'x' << client.bottom
                      << ", layout=" << GetLayout(dc) << ", pixel=" << pixel << '\n';
        CheckTray(pixel != RGB(255, 0, 255) && pixel != CLR_INVALID,
                  "country flag was not painted at the physical right edge");
        FillRect(dc, &client, static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
        SetLayout(dc, rtl ? LAYOUT_RTL : 0);
        SendMessageW(tree.hwnd_, WM_PRINTCLIENT, reinterpret_cast<WPARAM>(dc), PRF_CLIENT);
        SetLayout(dc, 0);
        const int centreX = (flag.left + flag.right) / 2;
        const int centreY = (flag.top + flag.bottom) / 2;
        const COLORREF nativePixel = GetPixel(dc, centreX, centreY);
        const COLORREF nativeBackground = GetPixel(dc, flag.right + tree.Scaled(1), centreY);
        CheckTray(nativePixel != CLR_INVALID && nativeBackground != CLR_INVALID,
                  "cannot read native country flag pixels");
        // Масштабирование может добавить полупрозрачность: эталон рисуем на том же фоне.
        background = CreateSolidBrush(nativeBackground);
        FillRect(dc, &flag, background);
        DeleteObject(background);
        CheckTray(DrawIconEx(dc, flag.left, flag.top, row.countryFlag->handle(),
                            flag.right - flag.left, flag.bottom - flag.top, 0, nullptr,
                            DI_NORMAL | DI_NOMIRROR) != FALSE,
                  "cannot draw country flag reference");
        const COLORREF expectedPixel = GetPixel(dc, centreX, centreY);
        if (nativePixel != expectedPixel)
            std::cerr << "native flag paint: rtl=" << rtl << ", dpi=" << tree.dpi_
                      << ", skin=" << static_cast<int>(tree.skin_) << ", row=" << index
                      << ", expected=" << expectedPixel << ", native=" << nativePixel << '\n';
        CheckTray(nativePixel == expectedPixel && nativePixel != nativeBackground,
                  "native list painting lost or misplaced the country flag");
        NMLVDISPINFOW info{};
        info.hdr.hwndFrom = tree.hwnd_;
        info.hdr.code = LVN_GETDISPINFOW;
        info.item.mask = LVIF_TEXT;
        info.item.iItem = index;
        info.item.iSubItem = ColRemote;
        CheckTray(tree.OnNotify(&info.hdr, result) && info.item.pszText &&
                  (std::wstring(info.item.pszText).empty() || rtl),
                  "native address text overlaps the custom-drawn country flag");
    }

    static void TestFlagResources() {
        struct Probe { size_t count = 0; bool valid = true; bool unknown = false; } probe;
        const auto inspect = [](HMODULE module, LPCWSTR, LPWSTR name, LONG_PTR value) -> BOOL {
            auto& state = *reinterpret_cast<Probe*>(value);
            if (!IS_INTRESOURCE(name)) { state.valid = false; return FALSE; }
            const auto id = reinterpret_cast<ULONG_PTR>(name);
            if (id < IDI_GEOIP_FLAG_UNKNOWN) return TRUE;
            if (id == IDI_GEOIP_FLAG_UNKNOWN) state.unknown = true;
            const HRSRC resource = FindResourceW(module, name, RT_GROUP_ICON);
            const HGLOBAL data = resource ? LoadResource(module, resource) : nullptr;
            const auto* group = data ? static_cast<const BYTE*>(LockResource(data)) : nullptr;
            // Заголовок группы — 6 байт, единственная запись кадра 24×24 — 14 байт.
            if (!group || SizeofResource(module, resource) != 20 ||
                group[4] != 1 || group[5] != 0 || group[6] != 24 || group[7] != 24) {
                state.valid = false;
                return FALSE;
            }
            for (int size : {16, 24, 32, 48, 64}) {
                HICON icon = static_cast<HICON>(LoadImageW(module, name, IMAGE_ICON,
                                                           size, size, LR_DEFAULTCOLOR));
                if (!icon) { state.valid = false; return FALSE; }
                DestroyIcon(icon);
            }
            ++state.count;
            return TRUE;
        };
        CheckTray(EnumResourceNamesW(GetModuleHandleW(nullptr), RT_GROUP_ICON, inspect,
                                    reinterpret_cast<LONG_PTR>(&probe)) && probe.valid &&
                  probe.unknown && probe.count >= 252,
                  "country or unknown-country icon resources are missing or invalid");
    }

    static void TestDebugCounters() {
        FlowStore flows;
        flows.processes_[11].connections.try_emplace(1);
        flows.processes_[11].connections.try_emplace(2);
        flows.processes_[22].connections.try_emplace(3);
        flows.ownerIndexes_.tcpV4.try_emplace(FlowKey{});
        flows.ndisConnections_[FlowKey{}] = 1;
        DebugCounters::Snapshot sample;
        flows.ReadDebugCounters(sample);
        CheckTray(sample.values[DebugCounters::FlowProcesses] == 2 &&
                  sample.values[DebugCounters::FlowConnections] == 3 &&
                  sample.values[DebugCounters::FlowNdisConnections] == 1 &&
                  sample.values[DebugCounters::OwnerTcpV4] == 1 &&
                  sample.values[DebugCounters::OwnerTcpV6] == 0,
                  "flow diagnostics returned incorrect sizes");
        CheckDebugBusy(flows.mtx_, [&](auto& out) { flows.ReadDebugCounters(out); });

        RuleStore rules;
        Rule rule;
        rule.scope = RuleScope::Global;
        rules.Add(rule);
        rules.SetInheritance(L"C:\\debug-counter.exe", RuleInheritance::Enabled);
        rules.ReadDebugCounters(sample);
        CheckTray(sample.values[DebugCounters::Rules] == 1 &&
                  sample.values[DebugCounters::RuleIds] == 1 &&
                  sample.values[DebugCounters::RuleCandidates] == 1 &&
                  sample.values[DebugCounters::RuleApps] == 0 &&
                  sample.values[DebugCounters::RuleInheritanceBuckets] == 1 &&
                  sample.values[DebugCounters::RuleInheritanceSettings] == 1 &&
                  sample.values[DebugCounters::RuleNameReferences] == 1 &&
                  sample.values[DebugCounters::RuleInterfaceCandidates] == 0,
                  "rule diagnostics returned incorrect sizes");
        CheckDebugBusy(rules.mtx_, [&](auto& out) { rules.ReadDebugCounters(out); });
        pmkext::ProcessTable processEvents;
        processEvents.ReadDebugCounters(sample);
        CheckTray(sample.values[DebugCounters::ProcessEntries] == 0 &&
                  sample.values[DebugCounters::ProcessRetired] == 0 &&
                  sample.values[DebugCounters::ProcessLateLineages] == 0 &&
                  sample.values[DebugCounters::ProcessPaths] == 0,
                  "process event diagnostics returned incorrect sizes");
        CheckDebugBusy(detail::aliveCache().mtx, [](auto& out) {
            size_t size = 0;
            if (TryGetSystemProcessCacheSize(size))
                out.values[DebugCounters::SystemProcesses] = size;
        });
        Ingest::Instance().ReadDebugCounters(sample);
        CheckTray(sample.values[DebugCounters::PendingGroups] == 0 &&
                  sample.values[DebugCounters::WaitingRequests] == 0 &&
                  sample.values[DebugCounters::Verdicts] == 0,
                  "empty ingest diagnostics returned incorrect sizes");
        std::cout << "debug counters: collection sizes and nonblocking reads passed\n";
    }

    static void Publish(Monitor& monitor, Snapshot snapshot) {
        std::lock_guard<std::mutex> lock(monitor.publishMtx_);
        monitor.published_ = std::move(snapshot);
        monitor.publishedReady_ = true;
    }

    static void FillTextCopies(TreeList& list, int selected) {
        list.SetTipText(std::wstring(100000, L'p'));
        list.tipRow_ = list.pendRow_ = selected;
        list.tipVisible_ = true;
        SetTimer(list.hwnd_, TreeList::kTipTimer, TreeList::kTipDelayMs, nullptr);
        for (auto& text : list.displayText_) text.assign(100000, L'a');
        list.textWidths_.Get(L"cached-row-name.exe", false, [] { return 100; });
    }

    static void CheckReleased(const TreeList& list) {
        CheckTray(list.rows().empty() && list.rows().capacity() == 0 &&
                  ListView_GetItemCount(list.hwnd()) == 0 && list.Selected() < 0,
                  "hidden list retained rows, their allocation or item state");
        CheckTray(!list.tipVisible_ && list.tipRow_ < 0 && list.pendRow_ < 0 &&
                  list.tipText_.empty() && list.tipText_.capacity() < 32 &&
                  list.textWidths_.empty(),
                  "hidden list retained tooltip text, pending tooltip or width cache");
        for (const auto& text : list.displayText_)
            CheckTray(text.empty() && text.capacity() < 32,
                      "hidden list retained a display text buffer");
    }
};

namespace {
struct AppStorageTestAccess {
    struct RuleSelectionProbe {
        static inline RuleSelectionProbe* active = nullptr;
        int expectedCount = 0;
        int expectedRow = -1;
        std::wstring expectedName;
        bool inspected = false;
        bool disableAndSave = false;
        std::string error;

        static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
            HWND dialog = Ui::ModalWindow();
            if (!dialog || !active) return;
            KillTimer(nullptr, timer);
            auto& probe = *active;
            probe.inspected = true;
            HWND list = GetDlgItem(dialog, 400);
            if (!list || ListView_GetItemCount(list) != probe.expectedCount) {
                probe.error = "wrong rule group opened";
            } else if (ListView_GetNextItem(list, -1, LVNI_SELECTED) != probe.expectedRow) {
                probe.error = "wrong rule selected";
            } else if (probe.expectedRow >= 0) {
                wchar_t name[128]{};
                ListView_GetItemText(list, probe.expectedRow, 1, name, static_cast<int>(std::size(name)));
                RECT item{}, client{}, header{};
                HWND headerWindow = ListView_GetHeader(list);
                GetClientRect(list, &client);
                GetWindowRect(headerWindow, &header);
                MapWindowPoints(nullptr, list, reinterpret_cast<POINT*>(&header), 2);
                if (name != probe.expectedName ||
                    !ListView_GetItemRect(list, probe.expectedRow, &item, LVIR_BOUNDS) ||
                    item.top < header.bottom || item.bottom > client.bottom ||
                    (probe.expectedRow > 0 && ListView_GetTopIndex(list) == 0)) {
                    probe.error = "selected rule is incorrect or not fully visible";
                }
            }
            if (probe.disableAndSave && probe.error.empty()) {
                ListView_SetCheckState(list, 0, FALSE);
                PostMessageW(dialog, WM_COMMAND, IDOK, 0);
            } else {
                PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
            }
        }
    };

    static LRESULT CALLBACK HostProc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
        if (message == WM_NCCREATE) {
            auto* create = reinterpret_cast<CREATESTRUCTW*>(lp);
            SetWindowLongPtrW(window, GWLP_USERDATA,
                              reinterpret_cast<LONG_PTR>(create->lpCreateParams));
        }
        auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (app && app->list_.hwnd()) {
            if (message == WM_SHOWWINDOW || message == WM_SIZE || message == WM_DROPFILES)
                return app->WndProc(window, message, wp, lp);
            if (message == WM_NOTIFY) {
                LRESULT result = 0;
                if (app->list_.OnNotify(reinterpret_cast<LPNMHDR>(lp), result)) return result;
            }
        }
        return DefWindowProcW(window, message, wp, lp);
    }

    static inline bool socksServiceActive = false;

    static LRESULT CALLBACK ShutdownProc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
        if (message == WM_NCCREATE) {
            auto* create = reinterpret_cast<CREATESTRUCTW*>(lp);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
        }
        auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (app && (message == WM_QUERYENDSESSION || message == WM_ENDSESSION || message == WM_DESTROY))
            return app->WndProc(window, message, wp, lp);
        return DefWindowProcW(window, message, wp, lp);
    }

    static void TestSocksEndSession() {
        wchar_t directory[MAX_PATH]{}, path[MAX_PATH]{};
        CheckTray(GetTempPathW(MAX_PATH, directory) && GetTempFileNameW(directory, L"fxe", 0, path),
                  "cannot create end-session database");
        AppSocksSetting setting;
        setting.appPath = LR"(C:\SessionExitTests\application.exe)";
        setting.endpoint = L"fx-session-" + std::to_wstring(GetCurrentProcessId()) + L".example:1080";
        setting.enabled = true;
        std::wstring error;
        {
            RuleDb writer;
            CheckTray(writer.Open(path, error) && writer.SaveAll({}, error, {}, {}, {setting}),
                      "cannot save end-session SOCKS fixture");
        }
        std::wstring alias;
        CheckTray(SocksProxy::InterfaceName(setting, alias), "cannot build session proxy alias");
        const std::wstring stopName = L"Global\\WintunSocks.Stop." + alias;
        const std::wstring base = L"Global\\FirewallX.SessionExit.Tests." + std::to_wstring(GetCurrentProcessId());
        const std::wstring desktopName = base + L".Desktop", mutexName = base + L".Mutex";
        HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, stopName.c_str());
        CheckTray(stop != nullptr, "cannot create end-session Stop fixture");
        SocksProxy::ShutdownHooks hooks{path, desktopName.c_str(), mutexName.c_str(), [] { return socksServiceActive; }};
        SocksProxy::SetShutdownHooks(&hooks);
        WNDCLASSW windowClass{};
        windowClass.lpfnWndProc = ShutdownProc;
        windowClass.hInstance = GetModuleHandleW(nullptr);
        windowClass.lpszClassName = L"FirewallX.TestSocksEndSession";
        CheckTray(RegisterClassW(&windowClass) != 0, "cannot register end-session test window");
        for (bool service : {false, true}) {
            for (bool endSession : {false, true}) {
                socksServiceActive = service;
                {
                    SocksProxy::ProcessLifetime lifetime(SocksProxy::Owner::Desktop);
                    App app(&lifetime);
                    HWND window = CreateWindowExW(0, windowClass.lpszClassName, L"", 0, 0, 0, 1, 1,
                        HWND_MESSAGE, nullptr, windowClass.hInstance, &app);
                    CheckTray(window != nullptr, "cannot create end-session test window");
                    app.hwnd_ = window;
                    CheckTray(SendMessageW(window, WM_QUERYENDSESSION, 0, 0) == TRUE,
                              "desktop refused end-session query");
                    SendMessageW(window, WM_ENDSESSION, FALSE, 0);
                    CheckTray(IsWindow(window) && !app.exiting_ && WaitForSingleObject(stop, 0) == WAIT_TIMEOUT,
                              "canceled end-session stopped the application or proxy");
                    if (endSession) {
                        SendMessageW(window, WM_QUERYENDSESSION, 0, 0);
                        SendMessageW(window, WM_ENDSESSION, TRUE, 0);
                        CheckTray(IsWindow(window) && app.hwnd_ == window &&
                                  WaitForSingleObject(stop, 0) == WAIT_TIMEOUT,
                                  "confirmed end-session destroyed the window or stopped the proxy");
                        HANDLE marker = OpenEventW(SYNCHRONIZE, FALSE, desktopName.c_str());
                        if (marker) CloseHandle(marker);
                        CheckTray(marker != nullptr, "end-session started desktop lifetime cleanup");
                    }
                    // Последующее разрушение окна при завершении Windows тоже не отправляет Stop.
                    DestroyWindow(window);
                    CheckTray(!IsWindow(window) && !app.hwnd_ &&
                              WaitForSingleObject(stop, 0) == (!endSession && !service ? WAIT_OBJECT_0 : WAIT_TIMEOUT),
                              "desktop exit ignored the Windows end-session or service state");
                    HANDLE marker = OpenEventW(SYNCHRONIZE, FALSE, desktopName.c_str());
                    if (marker) CloseHandle(marker);
                    CheckTray(!marker, "desktop exit retained the presence marker");
                    ResetEvent(stop);
                }
                CheckTray(WaitForSingleObject(stop, 0) == WAIT_TIMEOUT,
                          "desktop destructor repeated completed SOCKS cleanup");
                MSG quit{};
                PeekMessageW(&quit, nullptr, WM_QUIT, WM_QUIT, PM_REMOVE);
            }
        }
        UnregisterClassW(windowClass.lpszClassName, windowClass.hInstance);
        SocksProxy::SetShutdownHooks(nullptr);
        CloseHandle(stop);
        DeleteFileW(path);
    }

    static Snapshot FullSnapshot(std::initializer_list<uint64_t> generations) {
        Snapshot snapshot;
        snapshot.displayReady = true;
        snapshot.procs.reset(1);
        snapshot.conns.reset(generations.size());
        snapshot.connCount = snapshot.flowCount = generations.size();
        ProcItem& process = snapshot.procs[0];
        process.group = TrafficGroupKey::Host(GetCurrentProcessId());
        process.conns = {snapshot.conns.data(), snapshot.conns.size()};
        size_t index = 0;
        for (uint64_t generation : generations) {
            ConnItem& connection = snapshot.conns[index++];
            connection.pid = process.group.pid();
            connection.flowGeneration = generation;
            IpAddr local, remote;
            local.family = remote.family = AF_INET;
            local.b[0] = 192;
            local.b[1] = 0;
            local.b[2] = 2;
            local.b[3] = 1;
            remote.b[0] = 198;
            remote.b[1] = 51;
            remote.b[2] = 100;
            remote.b[3] = static_cast<uint8_t>(generation);
            connection.key = MakeFlowKey(Proto::Tcp, local, remote,
                                        static_cast<uint16_t>(40000 + generation), 443);
            connection.state = MIB_TCP_STATE_ESTAB;
            connection.dir = Dir::Out;
        }
        return snapshot;
    }

    static void Apply(App& app, Snapshot snapshot) {
        StorageTestAccess::Publish(app.monitor_, std::move(snapshot));
        CheckTray(app.ApplyMonitorSnapshot(), "full snapshot was not applied");
        CheckTray(!app.rowsReleased_ && app.snap_.displayReady,
                  "full snapshot did not resume the visible list");
    }

    static void TestBlacklistReason(App& app) {
        const UiLang language = CurrentUiLang();
        SetUiLang(UiLang::Russian);
        const uint64_t process = ProcIdentity(GetCurrentProcessId(), false);
        const bool expanded = app.IsProcessExpanded(process);
        if (!expanded) app.expansionOverrides_.insert(process);
        Rule allow;
        allow.scope = RuleScope::Global;
        allow.conds = CondNone;
        allow.action = RuleAction::Allow;
        allow.name = L"Разрешить HTTPS";
        const uint64_t ruleId = app.rules_.Add(allow);
        const auto snapshot = [&](const wchar_t* domain, bool blacklisted) {
            Snapshot value = FullSnapshot({71});
            ConnItem& connection = value.conns[0];
            connection.ruleId = ruleId;
            connection.ruleGlobal = true;
            connection.ruleAction = static_cast<int>(RuleAction::Block);
            connection.blockedAt = 1;
            connection.blacklistBlocked = blacklisted;
            connection.tlsDomainLabel = std::make_shared<const std::wstring>(domain);
            return value;
        };
        const auto reason = [&]() -> const std::wstring& {
            CheckTray(app.list_.rows().size() == 2, "blacklist reason has no visible connection row");
            return app.list_.rows()[1].col[ColReason];
        };
        Apply(app, snapshot(L"[domain.com]", true));
        CheckTray(reason() == L"Блокировать domain.com",
                  "blacklist reason retained the allow rule or domain brackets");
        Apply(app, snapshot(L"[other.domain.com]", true));
        CheckTray(reason() == L"Блокировать other.domain.com",
                  "reason cache retained the previous blacklisted domain");
        const bool enabled = DomainBlacklist::Enabled();
        CheckTray(DomainBlacklist::SetEnabled(false), "could not disable blacklist for reason test");
        app.RebuildRows();
        CheckTray(reason() == L"Блокировать other.domain.com",
                  "disabling blacklist changed the recorded block reason");
        CheckTray(DomainBlacklist::SetEnabled(enabled), "could not restore blacklist setting");
        Snapshot ended = snapshot(L"[other.domain.com]", true);
        ended.conns[0].blockedAt = 0;
        ended.conns[0].finished = true;
        Apply(app, std::move(ended));
        CheckTray(reason() == L"Блокировать other.domain.com" +
                      LoadStringRes(IDS_MON_SEPARATOR) + LoadStringRes(IDS_MON_FINISHED),
                  "END restored the allow rule in the visible reason column");
        Apply(app, snapshot(L"[other.domain.com]", false));
        CheckTray(reason().find(allow.name) != std::wstring::npos,
                  "blacklist reason leaked into a regular rule-based block");
        CheckTray(app.rules_.Remove(ruleId), "could not remove reason test rule");
        if (!expanded) app.expansionOverrides_.erase(process);
        SetUiLang(language);
    }

    static void TestPreferredInterfaceReason(App& app) {
        const uint64_t process = ProcIdentity(GetCurrentProcessId(), false);
        const bool expanded = app.IsProcessExpanded(process);
        if (!expanded) app.expansionOverrides_.insert(process);
        const auto snapshot = [&](UINT reason) {
            Snapshot value = FullSnapshot({72});
            ConnItem& connection = value.conns[0];
            connection.preferredInterfaceReason = reason;
            connection.ruleAction = static_cast<int>(RuleAction::Block);
            connection.blockedAt = 1;
            return value;
        };
        // Меняется только причина: остальные поля сигнатуры и поколение правил прежние.
        for (UINT id : {IDS_APP_INTERFACE_UNAVAILABLE, IDS_APP_INTERFACE_OTHER_BLOCKED,
                        IDS_APP_INTERFACE_UNAVAILABLE}) {
            Apply(app, snapshot(id));
            CheckTray(app.list_.rows().size() == 2 &&
                      app.list_.rows()[1].col[ColReason] == LoadStringRes(id) +
                          LoadStringRes(IDS_MON_SEPARATOR) + LoadStringRes(IDS_ACTION_BLOCK),
                      "reason column cache lost or retained an old preferred-interface restriction");
        }
        Snapshot policy = snapshot(0);
        policy.conns[0].byPolicy = true;
        policy.conns[0].policy = FirewallPolicy::AllowAll;
        Apply(app, std::move(policy));
        CheckTray(app.list_.rows()[1].col[ColReason].find(
                      FirewallPolicies::Name(FirewallPolicy::AllowAll)) != std::wstring::npos,
                  "interface restriction leaked into a policy-based reason");
        if (!expanded) app.expansionOverrides_.erase(process);
    }

    static void CheckSelection(const App& app, const TreeList::RowKey& key) {
        const int selected = app.list_.Selected();
        CheckTray(selected >= 0 && selected < static_cast<int>(app.list_.rows().size()) &&
                  app.list_.rows()[static_cast<size_t>(selected)].key == key &&
                  app.selValid_ && app.selKey_ == key && app.GetSelection().hasConn,
                  "restoring the window lost selection or selected another connection");
    }

    static void CheckNoSelection(const App& app) {
        CheckTray(app.list_.Selected() < 0 && !app.selValid_ && !app.GetSelection().valid,
                  "missing or deselected connection restored a stale selection");
    }

    static void TestRuleTemplates() {
        App app;
        App::Selection selection;
        selection.valid = true;
        selection.appName = L"Selected interface";
        for (uint32_t index : {0u, 7u}) {
            selection.group = TrafficGroupKey::Ndis(index);
            selection.hasConn = false;
            selection.isGroup = true;
            const Rule group = app.MakeRuleTemplate(selection, true);
            CheckTray(group.isGlobal() && group.appPath.empty(),
                      "global command created an interface group rule");
            selection.hasConn = true;
            selection.isGroup = false;
            selection.conn.key.source = TrafficSource::Ndis;
            selection.conn.key.interfaceIndex = index;
            const Rule connection = app.MakeRuleTemplate(selection, true);
            CheckTray(connection.isGlobal() && connection.appPath.empty(),
                      "global command created an interface connection rule");
        }
        selection.group = TrafficGroupKey::Host(GetCurrentProcessId());
        selection.hasConn = false;
        selection.appPath = L"C:/Apps/rule-template.exe";
        CheckTray(app.MakeRuleTemplate(selection, true).isGlobal() &&
                      app.MakeRuleTemplate(selection, false).scope == RuleScope::App,
                  "interface fix changed host rule creation");
        const auto snapshot = net::SharedNetworkInterfaces().GetSnapshot();
        CheckTray(snapshot != nullptr, "no interface snapshot for rule template");
        for (const auto& entry : snapshot->interfaces) {
            if (!entry.up || !entry.number || entry.name.empty()) continue;
            selection.group = TrafficGroupKey::Ndis(entry.number);
            const Rule rule = app.MakeRuleTemplate(selection, false);
            CheckTray(rule.isInterface() && rule.appPath == entry.name,
                      "ordinary interface group command lost its scope");
            selection.hasConn = true;
            selection.conn.key.interfaceIndex = entry.number;
            const Rule flow = app.MakeRuleTemplate(selection, false);
            CheckTray(flow.isInterface() && flow.appPath == entry.name,
                      "ordinary interface connection command lost its scope");
            break;
        }
        selection.group = TrafficGroupKey::Host(GetCurrentProcessId());
        selection.hasConn = true;
        selection.conn.key.source = TrafficSource::Host;
        for (const auto& entry : snapshot->interfaces) {
            if (!entry.up || !entry.number || entry.name.empty()) continue;
            selection.conn.interfaceIndex = entry.number;
            for (const auto& name : {
                    std::make_shared<const std::wstring>(L"Former adapter Сеть 网络"),
                    std::make_shared<const std::wstring>()}) {
                selection.conn.interfaceName = name;
                for (bool global : {false, true}) {
                    const Rule rule = app.MakeRuleTemplate(selection, global);
                    CheckTray(rule.interfaceName == *name && !(rule.conds & CondInterface),
                              "stored connection template adopted the current owner of an old IfIndex");
                }
            }
            break;
        }
        selection.conn.interfaceName.reset();
        selection.group = TrafficGroupKey::Ndis(0);
        selection.hasConn = false;
        const Rule unknown = app.MakeRuleTemplate(selection, false);
        CheckTray(unknown.isInterface() && unknown.appPath.empty(),
                  "unknown interface placeholder became a group identity");
    }

    static void TestOpenRules(App& app) {
        constexpr int count = 64;
        constexpr int target = 57;
        const std::wstring appPath = L"C:\\Tests\\child.exe";
        const std::wstring parentPath = L"C:\\Tests\\parent.exe";
        const std::wstring interfaceName = L"Test interface";
        const auto makeRules = [&](RuleScope scope, const std::wstring& path, const std::wstring& prefix) {
            std::vector<Rule> rules;
            for (int i = 0; i < count; ++i) {
                Rule rule;
                rule.autoName = false;
                rule.name = prefix + (i == 5 || i == target ? L" duplicate" : std::to_wstring(i));
                rules.push_back(rule);
            }
            app.rules_.Replace(scope, path, prefix, std::move(rules));
        };
        makeRules(RuleScope::App, appPath, L"child");
        makeRules(RuleScope::App, parentPath, L"parent");
        makeRules(RuleScope::Global, L"", L"global");
        makeRules(RuleScope::PostApp, L"", L"postapp");
        makeRules(RuleScope::Interface, interfaceName, L"interface");
        const auto child = app.rules_.ForApp(appPath);
        const auto parent = app.rules_.ForApp(parentPath);
        const auto global = app.rules_.Globals();
        const auto postapp = app.rules_.PostApps();
        const auto interfaceRules = app.rules_.InterfaceRules(interfaceName);
        CheckTray(child.size() == count && parent.size() == count && global.size() == count &&
                  postapp.size() == count && interfaceRules.size() == count,
                  "could not prepare rule groups");

        app.snap_ = FullSnapshot({11});
        ProcItem& process = app.snap_.procs[0];
        ConnItem& connection = app.snap_.conns[0];
        process.path = appPath;
        process.name = L"child.exe";
        const auto check = [&](uint64_t id, const std::vector<Rule>& expected, int row,
                               bool selectMatched, bool groupRow, bool ndis = false,
                               bool useConnectionId = false) {
            process.group = ndis ? TrafficGroupKey::Ndis(987654) : TrafficGroupKey::Host(GetCurrentProcessId());
            connection.ruleId = id;
            std::vector<TreeList::Row> rows(2);
            rows[0].isGroup = true;
            rows[0].key = MakeRowKey(process, nullptr);
            rows[0].ruleId = id;
            rows[1].groupRow = 0;
            rows[1].key = MakeRowKey(process, &connection);
            rows[1].ruleId = useConnectionId ? 0 : id;
            app.list_.SetRows(std::move(rows));
            app.list_.Select(groupRow ? 0 : 1);

            RuleSelectionProbe probe;
            probe.expectedCount = static_cast<int>(expected.size());
            probe.expectedRow = row;
            if (row >= 0) probe.expectedName = expected[static_cast<size_t>(row)].name;
            RuleSelectionProbe::active = &probe;
            const UINT_PTR timer = SetTimer(nullptr, 0, 20, RuleSelectionProbe::Tick);
            CheckTray(timer != 0, "could not start rule selection probe");
            app.OpenAppRules(selectMatched);
            KillTimer(nullptr, timer);
            RuleSelectionProbe::active = nullptr;
            CheckTray(probe.inspected, "rule selection probe was not called");
            if (!probe.error.empty()) throw std::runtime_error(probe.error);
        };

        check(child[0].id, child, 0, true, false);
        check(child[target].id, child, target, true, false);
        check(child[target].id, child, target, true, false, false, true);
        check(parent[target].id, parent, target, true, false);
        check(global[target].id, global, target, true, false);
        check(postapp[target].id, postapp, target, true, false);
        check(interfaceRules[target].id, interfaceRules, target, true, false, true);
        check(0, child, 0, true, false);
        check(UINT64_MAX, child, 0, true, false);
        check(global[target].id, child, 0, false, false);
        check(global[target].id, child, 0, true, true);
        process.path = L"C:\\Tests\\no-rules.exe";
        check(0, {}, -1, true, false);

        app.list_.SetRows({});
        app.snap_ = Snapshot{};
        for (const Rule& rule : app.rules_.All()) app.rules_.Remove(rule.id);
        std::cout << "rule selection: matching groups, scrolling and fallbacks passed\n";
    }

    static void TestDropFiles(App& app) {
        struct TemporaryFiles {
            std::wstring directory, executable, emptyExecutable, text, executableDirectory;
            ~TemporaryFiles() {
                DeleteFileW(executable.c_str());
                DeleteFileW(emptyExecutable.c_str());
                DeleteFileW(text.c_str());
                RemoveDirectoryW(executableDirectory.c_str());
                RemoveDirectoryW(directory.c_str());
                DeleteFileW(directory.c_str());
            }
        } files;
        wchar_t tempPath[MAX_PATH]{}, tempName[MAX_PATH]{};
        const DWORD tempLength = GetTempPathW(static_cast<DWORD>(std::size(tempPath)), tempPath);
        CheckTray(tempLength && tempLength < std::size(tempPath) &&
                  GetTempFileNameW(tempPath, L"fxd", 0, tempName),
                  "could not create temporary drop directory");
        files.directory = tempName;
        CheckTray(DeleteFileW(files.directory.c_str()) && CreateDirectoryW(files.directory.c_str(), nullptr),
                  "could not create temporary drop directory");
        files.executable = files.directory + L"\\Пример.ExE";
        files.emptyExecutable = files.directory + L"\\empty.exe";
        files.text = files.directory + L"\\other.txt";
        files.executableDirectory = files.directory + L"\\folder.exe";
        for (const auto& path : {files.executable, files.emptyExecutable, files.text}) {
            const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            CheckTray(file != INVALID_HANDLE_VALUE, "could not create a dropped test file");
            CloseHandle(file);
        }
        CheckTray(CreateDirectoryW(files.executableDirectory.c_str(), nullptr),
                  "could not create a dropped test directory");

        AcceptFileDrops(app.hwnd_);
        CheckTray((GetWindowLongPtrW(app.hwnd_, GWL_EXSTYLE) & WS_EX_ACCEPTFILES) != 0,
                  "main window does not accept dropped files");
        for (const UINT message : std::initializer_list<UINT>{WM_DROPFILES, WM_COPYDATA, 0x0049}) {
            CHANGEFILTERSTRUCT filter{sizeof(filter)};
            CheckTray(ChangeWindowMessageFilterEx(app.hwnd_, message, MSGFLT_ALLOW, &filter) &&
                      (filter.ExtStatus == MSGFLTINFO_ALREADYALLOWED_FORWND ||
                       filter.ExtStatus == MSGFLTINFO_ALLOWED_HIGHER),
                      "main window did not allow a file-drop message");
        }

        Rule rule;
        rule.autoName = false;
        rule.name = L"Dropped executable rule";
        rule.enabled = true;
        app.rules_.Replace(RuleScope::App, files.executable, L"Пример.ExE", {rule});
        const auto send = [&](std::initializer_list<std::wstring> paths, int expectedCount,
                              bool disableAndSave = false) {
            size_t characters = 1;
            for (const auto& path : paths) characters += path.size() + 1;
            HGLOBAL drop = GlobalAlloc(GHND, sizeof(DROPFILES) + characters * sizeof(wchar_t));
            CheckTray(drop != nullptr, "could not allocate dropped file list");
            auto* data = static_cast<DROPFILES*>(GlobalLock(drop));
            if (!data) {
                GlobalFree(drop);
                CheckTray(false, "could not lock dropped file list");
            }
            data->pFiles = sizeof(DROPFILES);
            data->fWide = TRUE;
            auto* next = reinterpret_cast<wchar_t*>(reinterpret_cast<BYTE*>(data) + sizeof(DROPFILES));
            for (const auto& path : paths) {
                next = std::copy(path.begin(), path.end(), next);
                *next++ = L'\0';
            }
            *next = L'\0';
            GlobalUnlock(drop);

            RuleSelectionProbe probe;
            probe.expectedCount = expectedCount;
            probe.expectedRow = expectedCount > 0 ? 0 : -1;
            probe.expectedName = rule.name;
            probe.disableAndSave = disableAndSave;
            RuleSelectionProbe::active = &probe;
            const UINT_PTR timer = SetTimer(nullptr, 0, 20, RuleSelectionProbe::Tick);
            if (!timer) {
                RuleSelectionProbe::active = nullptr;
                GlobalFree(drop);
                CheckTray(false, "could not start dropped file probe");
            }
            SendMessageW(app.hwnd_, WM_DROPFILES, reinterpret_cast<WPARAM>(drop), 0);
            KillTimer(nullptr, timer);
            RuleSelectionProbe::active = nullptr;
            CheckTray(probe.inspected == (expectedCount >= 0), "unexpected dropped file editor state");
            if (!probe.error.empty()) throw std::runtime_error(probe.error);
        };

        const std::wstring missing = files.directory + L"\\missing.exe";
        send({files.text, files.executableDirectory, missing, files.executable}, 1, true);
        const auto saved = app.rules_.ForApp(files.executable);
        CheckTray(saved.size() == 1 && !saved.front().enabled,
                  "changes made to dropped executable rules were not saved");
        send({files.emptyExecutable, files.executable}, 0);
        send({files.text, files.executableDirectory, missing}, -1);
        EnableWindow(app.hwnd_, FALSE);
        send({files.executable}, -1);
        EnableWindow(app.hwnd_, TRUE);
        for (const Rule& savedRule : app.rules_.All()) app.rules_.Remove(savedRule.id);
        std::cout << "file drops: executable selection, rules, saving and disabled window passed\n";
    }

    static void TestCopyShortcut(App& app) {
        struct Cleanup {
            App& app;
            BYTE keyboard[256]{};
            bool keyboardSaved = false;
            ~Cleanup() {
                if (keyboardSaved) SetKeyboardState(keyboard);
                probeClipboard = false;
                clipboardOpen = false;
                clipboardText.clear();
                app.list_.SetRows({});
                if (app.edFilter_) DestroyWindow(app.edFilter_);
                app.edFilter_ = nullptr;
                if (app.accel_) DestroyAcceleratorTable(app.accel_);
                app.accel_ = nullptr;
            }
        } cleanup{app};

        ACCEL accelerator{FVIRTKEY, VK_F5, IDM_REFRESH};
        app.accel_ = CreateAcceleratorTableW(&accelerator, 1);
        app.edFilter_ = CreateWindowExW(0, L"EDIT", L"", WS_CHILD,
                                       0, 0, 100, 24, app.hwnd_, nullptr, app.inst_, nullptr);
        CheckTray(app.accel_ && app.edFilter_, "could not create shortcut test controls");
        CheckTray(GetKeyboardState(cleanup.keyboard) != FALSE, "could not read keyboard state");
        cleanup.keyboardSaved = true;
        BYTE keyboard[256];
        std::memcpy(keyboard, cleanup.keyboard, sizeof(keyboard));
        keyboard[VK_CONTROL] |= 0x80;
        keyboard[VK_MENU] &= 0x7f;
        keyboard[VK_SHIFT] &= 0x7f;
        CheckTray(SetKeyboardState(keyboard) != FALSE, "could not set Ctrl state");

        std::vector<TreeList::Row> rows(3);
        rows[0].isGroup = true;
        rows[0].col[ColProcess] = L"тест.exe";
        rows[0].col[ColPid] = L"1234";
        rows[1].groupRow = 0;
        rows[1].col[ColRemote] = L"192.0.2.1:443";
        rows[1].col[ColProto] = L"TCP";
        rows[1].tlsDomainLabel = std::make_shared<const std::wstring>(L"пример.рф");
        rows[2].groupRow = 0;
        rows[2].col[ColRemote] = L"192.0.2.2:80";
        app.list_.SetRows(std::move(rows));
        app.list_.Select(1);
        CheckTray(app.list_.Selected() == 1, "could not select a connection for copying");

        probeClipboard = true;
        clipboardProbe = nullptr;
        MSG msg{};
        msg.hwnd = app.list_.hwnd();
        msg.message = WM_KEYDOWN;
        msg.wParam = 'C';
        CheckTray(app.PreTranslate(msg) && clipboardProbe == app.hwnd_ && !clipboardOpen &&
                  clipboardText == L"тест.exe пример.рф\t192.0.2.1:443\t\t\t\t1234\t\tTCP\t\t\r\n",
                  "Ctrl+C did not copy exactly the selected Unicode connection row");

        clipboardProbe = nullptr;
        clipboardText = L"unchanged";
        msg.hwnd = app.edFilter_;
        CheckTray(!app.PreTranslate(msg) && !clipboardProbe && clipboardText == L"unchanged",
                  "Ctrl+C in the filter was intercepted by the list");
        msg.hwnd = app.hwnd_;
        CheckTray(!app.PreTranslate(msg) && !clipboardProbe,
                  "Ctrl+C outside the list copied a connection");
        msg.hwnd = app.list_.hwnd();
        msg.wParam = 'X';
        CheckTray(!app.PreTranslate(msg) && !clipboardProbe,
                  "another Ctrl shortcut copied a connection");
        msg.wParam = 'C';
        keyboard[VK_CONTROL] &= 0x7f;
        CheckTray(SetKeyboardState(keyboard) != FALSE, "could not clear Ctrl state");
        CheckTray(!app.PreTranslate(msg) && !clipboardProbe,
                  "C without Ctrl copied a connection");

        keyboard[VK_CONTROL] |= 0x80;
        CheckTray(SetKeyboardState(keyboard) != FALSE, "could not restore Ctrl state");
        ListView_SetItemState(app.list_.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        CheckTray(app.list_.Selected() < 0 && app.PreTranslate(msg) && !clipboardProbe &&
                  clipboardText == L"unchanged",
                  "Ctrl+C without a selection changed the clipboard");
        std::cout << "copy shortcut: selected row, empty selection and focus passed\n";
    }

    static void TestGeoIpRows() {
        GeoIpFixture::FixtureDir dir;
        const auto data = dir.path / L"geoip";
        std::filesystem::create_directory(data);
        App app;
        app.inst_ = GetModuleHandleW(nullptr);
        WNDCLASSW wc{};
        wc.lpfnWndProc = HostProc;
        wc.hInstance = app.inst_;
        wc.lpszClassName = L"FirewallXGeoIpRowsTests";
        CheckTray(RegisterClassW(&wc) != 0, "could not register GeoIP host");
        app.hwnd_ = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, L"", WS_OVERLAPPEDWINDOW,
                                   -30000, -30000, 1600, 500, nullptr, nullptr, app.inst_, &app);
        struct Cleanup {
            App& app;
            ~Cleanup() {
                app.list_.Destroy();
                if (app.hwnd_) DestroyWindow(app.hwnd_);
                SetUiLang(UiLang::English);
            }
        } cleanup{app};
        CheckTray(app.hwnd_ && app.list_.Create(app.hwnd_, app.inst_, kListId),
                  "could not create GeoIP list");
        ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
        const uint64_t process = ProcIdentity(GetCurrentProcessId(), false);
        app.expansionOverrides_.insert(process);
        const auto snapshot = [&] {
            auto value = FullSnapshot({11, 22, 33});
            const uint8_t v4[] = {1, 1, 1, 1};
            const uint8_t v6[16] = {0x20, 0x01};
            value.conns[0].key.remote = IpAddr::Raw4(v4);
            value.conns[1].key.remote = IpAddr::Raw4(v4);
            value.conns[2].key.remote = IpAddr::Raw6(v6);
            return value;
        };
        CheckTray(!app.geoIp_.OpenDirectory(data.wstring()), "empty GeoIP directory was accepted");
        Apply(app, snapshot());
        CheckTray(app.list_.rows().size() == 4 && !app.list_.rows()[1].countryFlag &&
                  !app.list_.rows()[3].countryFlag, "missing databases displayed a flag");
        GeoIpFixture::WriteFile(data / L"geoipv4.bin", GeoIpFixture::Fixture(4));
        CheckTray(app.geoIp_.OpenDirectory(data.wstring()), "could not open IPv4 fixture");
        Apply(app, snapshot());
        auto record = app.list_.rows()[1].geoIp;
        auto icon = app.list_.rows()[1].countryFlag;
        CheckTray(record && record->country == 0x4155, "IPv4 country record is missing or incorrect");
        CheckTray(icon != nullptr, "country flag icon could not be loaded from executable resources");
        CheckTray(record == app.list_.rows()[2].geoIp && icon == app.list_.rows()[2].countryFlag,
                  "IPv4 rows did not share cached data and icons");
        CheckTray(!app.list_.rows()[3].countryFlag, "missing IPv6 database displayed a flag");
        CheckTray(app.geoIp_.cacheSize() == 2, "GeoIP cache has an unexpected entry count");
        app.RebuildRows();
        CheckTray(record == app.list_.rows()[1].geoIp && icon == app.list_.rows()[1].countryFlag,
                  "row rebuild recalculated GeoIP data or reloaded a flag");
        StorageTestAccess::TestFlagResources();
        const auto testRendering = [&] {
            const auto before = app.list_.rows()[1].geoIp;
            for (UiLang language : {UiLang::English, UiLang::Arabic}) {
                SetUiLang(language);
                app.list_.ApplyColumns();
                for (ListSkin skin : {ListSkin::Classic, ListSkin::Modern}) {
                    app.list_.SetSkin(skin);
                    for (UINT dpi : {96u, 144u, 192u}) {
                        StorageTestAccess::SetFlagTestDpi(app.list_, dpi);
                        StorageTestAccess::TestReasonTip(app.list_, 0);
                        StorageTestAccess::TestReasonTip(app.list_, 1);
                        StorageTestAccess::TestCountryFlag(app.list_, 1);
                        CheckTray(before == app.list_.rows()[1].geoIp,
                                  "DPI or skin change recalculated country or tooltip data");
                    }
                }
            }
            SetUiLang(UiLang::English);
            app.list_.ApplyColumns();
            app.list_.OnDpiChanged();
        };
        testRendering();
        GeoIpFixture::WriteFile(data / L"geoipv6.bin", GeoIpFixture::Fixture(6));
        CheckTray(app.geoIp_.OpenDirectory(data.wstring()), "could not open both GeoIP fixtures");
        Apply(app, snapshot());
        CheckTray(app.list_.rows()[3].countryFlag && app.list_.rows()[3].geoIp->country == 0x4341,
                  "IPv6 database did not provide its own country flag");
        const auto only6 = dir.path / L"only6";
        std::filesystem::create_directory(only6);
        GeoIpFixture::WriteFile(only6 / L"geoipv6.bin", GeoIpFixture::Fixture(6));
        CheckTray(app.geoIp_.OpenDirectory(only6.wstring()), "could not open IPv6-only fixture");
        Apply(app, snapshot());
        CheckTray(!app.list_.rows()[1].countryFlag && app.list_.rows()[3].countryFlag,
                  "missing IPv4 database reused the previous IPv4 flag");
        const auto unknown = dir.path / L"unknown";
        std::filesystem::create_directory(unknown);
        struct UnknownCase { const char* text; const wchar_t* details; };
        const UnknownCase unknownCases[] = {
            {"AS13335, Cloudflare, Inc.", L"AS13335\nCloudflare, Inc."},
            {"AS13335", L"AS13335"},
            {"Cloudflare, Inc.", L"Cloudflare, Inc."},
            {"A1, AS13335, Cloudflare, Inc.", L"AS13335\nCloudflare, Inc."},
            {"A2", L""}, {"O1", L""}, {"", L""}
        };
        for (const auto& value : unknownCases) {
            // Сначала закрываем отображения, чтобы Windows разрешила заменить тестовые базы.
            app.geoIp_.OpenDirectory((dir.path / L"missing").wstring());
            GeoIpFixture::WriteFile(unknown / L"geoipv4.bin", GeoIpFixture::Fixture(4, value.text));
            GeoIpFixture::WriteFile(unknown / L"geoipv6.bin", GeoIpFixture::Fixture(6, value.text));
            CheckTray(app.geoIp_.OpenDirectory(unknown.wstring()), "could not open unknown-country fixtures");
            Apply(app, snapshot());
            const auto unknownRecord = app.list_.rows()[1].geoIp;
            const auto unknownIcon = app.list_.rows()[1].countryFlag;
            CheckTray(unknownRecord && !unknownRecord->country && unknownRecord->details == value.details &&
                      !app.list_.rows()[3].geoIp->country,
                      "unknown-country fixture lost its ASN or organization");
            if (!*value.details) {
                CheckTray(!unknownIcon && !app.list_.rows()[2].countryFlag && !app.list_.rows()[3].countryFlag,
                          "empty GeoIP data displayed an unknown-country flag");
                continue;
            }
            CheckTray(unknownIcon && unknownIcon != icon && !app.list_.rows()[0].countryFlag &&
                      unknownIcon == app.list_.rows()[2].countryFlag &&
                      unknownIcon == app.list_.rows()[3].countryFlag &&
                      unknownRecord == app.list_.rows()[2].geoIp,
                      "unknown country did not share a separate cached icon for IPv4 and IPv6");
            app.RebuildRows();
            CheckTray(unknownRecord == app.list_.rows()[1].geoIp && unknownIcon == app.list_.rows()[1].countryFlag,
                      "row rebuild recalculated unknown-country data or reloaded its icon");
            StorageTestAccess::TestCountryFlag(app.list_, 1, value.details);
            StorageTestAccess::TestCountryFlag(app.list_, 3, value.details);
            if (std::string_view(value.text) == "AS13335, Cloudflare, Inc.") testRendering();
        }
        app.filterText_ = L"no_such_geoip_row";
        app.RebuildRows();
        CheckTray(app.list_.rows().empty() && app.geoIp_.cacheSize() == 0,
                  "filtered rows retained GeoIP cache entries");
        app.filterText_.clear();
        CheckTray(app.geoIp_.OpenDirectory(data.wstring()), "could not reopen GeoIP fixtures");
        Apply(app, snapshot());
        auto changed = snapshot();
        const uint8_t missing[] = {192, 0, 2, 1};
        changed.conns[0].key.remote = IpAddr::Raw4(missing);
        Apply(app, std::move(changed));
        CheckTray(!app.list_.rows()[1].countryFlag && app.list_.rows()[2].countryFlag,
                  "changed remote address retained the previous country flag");
        app.expansionOverrides_.erase(process);
        app.RebuildRows();
        CheckTray(app.list_.rows().size() == 1 && !app.list_.rows()[0].countryFlag &&
                  app.geoIp_.cacheSize() == 0, "collapsed group retained connection GeoIP records");
        std::cout << "GeoIP flags: countries, unknown country, cache, resources, missing families, tooltip, RTL, DPI and skins passed\n";
    }

    static void TestProcessTree(App& app) {
        app.edFilter_ = CreateWindowExW(0, L"EDIT", L"", WS_CHILD,
            0, 0, 100, 24, app.hwnd_, nullptr, app.inst_, nullptr);
        CheckTray(app.edFilter_ != nullptr, "could not create process filter control");
        auto& table = pmkext::ProcessTable::Instance();
        table.clear();
        const pmkext::ProcessCreated events[] = {
            {61008, 61004}, {61004, 61000}, {61000, 0}, {61012, 61000}, {61016, 99999}};
        table.applyCreated(events, static_cast<uint32_t>(std::size(events)));
        Snapshot snapshot;
        snapshot.displayReady = true;
        snapshot.procs.reset(7);
        snapshot.conns.reset(7);
        snapshot.connCount = 7;
        const DWORD pids[]{61008, 61004, 61000, 61012, 61016, 61000, 61004};
        for (size_t i = 0; i < 7; ++i) {
            ProcItem& p = snapshot.procs[i];
            p.group = i == 5 ? TrafficGroupKey::Ndis(pids[i]) : TrafficGroupKey::Host(pids[i]);
            p.ownerAmbiguous = i == 6;
            p.name = i == 0 ? L"needle.exe" : L"process-" + std::to_wstring(i) + L".exe";
            p.conns = {snapshot.conns.data() + i, 1};
            p.order = i;
            ConnItem& c = snapshot.conns[i];
            c.flowGeneration = 100 + i;
            c.pid = p.group.pid();
            IpAddr local{}, remote{};
            local.family = remote.family = AF_INET;
            remote.b[0] = 192; remote.b[1] = 0; remote.b[2] = 2; remote.b[3] = 1;
            c.key = MakeFlowKey(Proto::Tcp, local, remote, static_cast<uint16_t>(40000 + i), 443);
        }
        app.snap_ = std::move(snapshot);
        app.filterText_.clear();
        app.ResetSort();
        Settings::SetBool(Settings::Key::kListProcessTreeExpanded, true);
        app.BuildMenu();
        app.list_.onColumnClick = [&](int col) { app.SortColumn(col); };
        app.list_.onToggle = [&](int row) { app.ToggleProcess(row); };
        const auto clickHeader = [&](int column) {
            NMLISTVIEW event{};
            event.hdr = {app.list_.hwnd(), kListId, LVN_COLUMNCLICK};
            event.iSubItem = column;
            LRESULT result = 0;
            CheckTray(app.list_.OnNotify(&event.hdr, result), "column click was not handled");
        };
        const auto indexOf = [&](DWORD pid) {
            for (size_t i = 0; i < app.list_.rows().size(); ++i) {
                const auto& row = app.list_.rows()[i];
                if (row.isGroup && row.key.group == TrafficGroupKey::Host(pid) && !row.key.ownerAmbiguous)
                    return static_cast<int>(i);
            }
            return -1;
        };
        clickHeader(ColProcess);
        CheckTray(app.sortCol_ == kSortProcessTree && app.list_.rows().size() == 14 &&
                  Settings::GetBool(Settings::Key::kListProcessTree, false) &&
                  (GetMenuState(app.menu_, IDM_PROCESS_TREE, MF_BYCOMMAND) & MF_CHECKED),
                  "first process header click did not enable and persist the tree or check its menu item");
        const int root = indexOf(61000), child = indexOf(61004), grandchild = indexOf(61008);
        CheckTray(root == 0 && child == 2 && grandchild == 4 &&
                  app.list_.rows()[static_cast<size_t>(child)].parentRow == root &&
                  app.list_.rows()[static_cast<size_t>(grandchild)].parentRow == child &&
                  app.list_.rows()[static_cast<size_t>(grandchild + 1)].groupRow == grandchild,
                  "nested processes or their connection owners are incorrect");
        for (const auto& row : app.list_.rows())
            if (row.isGroup && (row.key.group.isNdis() || row.key.ownerAmbiguous || row.key.group.pid() == 61016))
                CheckTray(row.depth == 0 && row.parentRow == -1, "unknown owner or interface was nested as a process");
        MoveWindow(app.list_.hwnd(), 0, 0, 1100, 350, TRUE);
        for (ListSkin skin : {ListSkin::Classic, ListSkin::Modern}) {
            app.list_.SetSkin(skin);
            for (UINT dpi : {96u, 144u, 192u})
                StorageTestAccess::TestProcessTreeMetrics(app.list_, grandchild, dpi);
        }
        app.list_.OnDpiChanged();
        StorageTestAccess::TestDeepProcessInteraction(app.list_);

        NMITEMACTIVATE toggle{};
        toggle.hdr = {app.list_.hwnd(), kListId, NM_CLICK};
        toggle.iItem = child;
        toggle.ptAction = StorageTestAccess::ProcessExpanderPoint(app.list_, child);
        LRESULT result = 0;
        app.list_.OnNotify(&toggle.hdr, result);
        toggle.hdr.code = NM_DBLCLK;
        app.list_.OnNotify(&toggle.hdr, result);
        CheckTray(indexOf(61008) == -1 && app.list_.rows().size() == 11 &&
                  app.connectionText_.size() == 5,
                  "double-clicking an expander reopened the collapsed subtree");
        // Двойное нажатие вне раскрыватора по-прежнему переключает группу.
        toggle.hdr.code = NM_CLICK;
        toggle.ptAction.x += 100;
        app.list_.OnNotify(&toggle.hdr, result);
        toggle.hdr.code = NM_DBLCLK;
        app.list_.OnNotify(&toggle.hdr, result);
        CheckTray(indexOf(61008) >= 0, "double-clicking process text did not expand its group");
        app.ToggleProcess(child);
        app.list_.Select(child);
        NMLVKEYDOWN key{};
        key.hdr = {app.list_.hwnd(), kListId, LVN_KEYDOWN};
        key.wVKey = VK_SUBTRACT;
        app.list_.OnNotify(&key.hdr, result);
        CheckTray(app.list_.Selected() == root, "left navigation did not select the parent process");

        app.filterText_ = L"needle.exe";
        app.RebuildRows();
        CheckTray(app.list_.rows().size() == 4 && indexOf(61008) == 2 &&
                  app.list_.rows()[0].expanded && app.list_.rows()[1].expanded &&
                  app.list_.rows()[2].isGroup && app.list_.rows()[3].groupRow == 2,
                  "filter did not expose a matching process with its collapsed ancestors");
        const auto savedExpansion = app.expansionOverrides_;
        app.ToggleProcess(0);
        CheckTray(app.list_.rows().size() == 1 && !app.list_.rows()[0].expanded &&
                  app.expansionOverrides_ == savedExpansion,
                  "filter collapse was ignored or changed saved expansion");
        app.RebuildRows();
        CheckTray(app.list_.rows().size() == 1 && !app.list_.rows()[0].expanded,
                  "periodic rebuild reopened an explicitly collapsed filter branch");
        app.ToggleProcess(0);
        CheckTray(app.list_.rows().size() == 4 && app.list_.rows()[0].expanded,
                  "filter branch could not be reopened");
        app.ToggleProcess(1);
        CheckTray(app.list_.rows().size() == 2 && !app.list_.rows()[1].expanded,
                  "filter did not collapse an inserted ancestor");
        CheckTray(app.edFilter_ != nullptr && SetWindowTextW(app.edFilter_, L""),
                  "could not clear the process filter");
        app.OnFilterChanged();
        CheckTray(app.filterExpansion_.empty() && app.expansionOverrides_ == savedExpansion &&
                  indexOf(61008) == -1 && !app.list_.rows()[static_cast<size_t>(child)].expanded,
                  "clearing filter applied temporary clicks to the unfiltered tree");
        app.filterText_ = L"no-such-process-tree-row";
        app.RebuildRows();
        CheckTray(app.list_.rows().empty(), "empty tree filter retained process rows");
        app.filterText_.clear();
        app.expansionOverrides_.clear();
        app.RebuildRows();
        app.list_.Select(indexOf(61008));
        app.selKey_ = app.list_.rows()[static_cast<size_t>(app.list_.Selected())].key;
        app.selValid_ = true;
        const auto selected = app.selKey_;
        clickHeader(ColProcess);
        CheckTray(app.sortCol_ == ColProcess && app.sortAsc_ &&
                  !(GetMenuState(app.menu_, IDM_PROCESS_TREE, MF_BYCOMMAND) & MF_CHECKED),
                  "tree did not advance to ascending process names");
        clickHeader(ColProcess);
        CheckTray(app.sortCol_ == ColProcess && !app.sortAsc_, "process names did not advance to descending");
        clickHeader(ColProcess);
        CheckTray(app.sortCol_ == kSortNatural, "process header did not restore arrival order");
        app.WndProc(app.hwnd_, WM_COMMAND, IDM_PROCESS_TREE, 0);
        CheckTray(app.sortCol_ == kSortProcessTree && app.selValid_ && app.selKey_ == selected &&
                  app.list_.rows()[static_cast<size_t>(app.list_.Selected())].key == selected,
                  "View menu did not restore the tree or changed the selected process");
        app.WndProc(app.hwnd_, WM_COMMAND, IDM_COLLAPSE_ALL, 0);
        CheckTray(app.list_.rows().size() == 4 &&
                  !Settings::GetBool(Settings::Key::kListProcessTreeExpanded, true),
                  "collapse all did not hide process branches or persist tree expansion");
        app.WndProc(app.hwnd_, WM_COMMAND, IDM_EXPAND_ALL, 0);
        CheckTray(app.list_.rows().size() == 14, "expand all did not restore process branches");
        clickHeader(ColSent);
        CheckTray(app.sortCol_ == ColSent && !Settings::GetBool(Settings::Key::kListProcessTree, true),
                  "another sort column retained the hierarchy mode");
        for (const auto& row : app.list_.rows()) CheckTray(row.depth == 0, "flat sorting retained tree indentation");

        size_t languageCount = 0;
        const UiLangInfo* languages = UiLangs(languageCount);
        for (size_t i = 0; i < languageCount; ++i) {
            SetUiLang(languages[i].lang);
            CheckTray(!LoadStringRes(IDS_MENU_VIEW_PROCESS_TREE).empty(), "process tree menu translation is missing");
        }
        SetUiLang(UiLang::English);
        app.ResetSort();
        app.expansionOverrides_.clear();
        app.list_.onColumnClick = nullptr;
        app.list_.onToggle = nullptr;
        SetMenu(app.hwnd_, nullptr);
        Ui::CleanupMenuBitmaps(app.menu_);
        DestroyMenu(app.menu_);
        app.menu_ = app.policyMenu_ = nullptr;
        app.menuSigValid_ = false;
        DestroyWindow(app.edFilter_);
        app.edFilter_ = nullptr;
        table.clear();
        std::cout << "process tree: header cycle, View menu, nesting, filter, selection, branches, DPI, skins and translations passed\n";
    }

    static void TestNaturalProcessOrder(App& app) {
        const bool expanded = app.expandedByDefault_;
        app.ResetSort();
        app.filterText_.clear();
        app.expansionOverrides_.clear();
        app.expandedByDefault_ = true;
        const auto snapshot = [](size_t count) {
            const wchar_t* paths[]{
                LR"(C:\First\repeat.exe)", LR"(C:\Second\other.exe)",
                LR"(c:\FIRST\REPEAT.EXE)", LR"(C:\Third\repeat.exe)",
                L"", L"", LR"(C:\First\repeat.exe)",
                LR"(C:\Second\other.exe)", LR"(C:\First\repeat.exe)",
                LR"(C:\First\repeat.exe)"};
            Snapshot value;
            value.displayReady = true;
            value.procs.reset(count);
            value.conns.reset(count);
            value.connCount = count;
            for (size_t i = 0; i < count; ++i) {
                ProcItem& p = value.procs[i];
                p.group = i == 8 ? TrafficGroupKey::Ndis(63008)
                                 : TrafficGroupKey::Host(static_cast<DWORD>(63000 + i));
                p.ownerAmbiguous = i == 9;
                p.name = L"repeat.exe";
                p.path = paths[i];
                p.pathKnown = !p.path.empty();
                if (p.pathKnown) p.pathInfo = std::make_shared<const ProcessPathInfo>(p.path);
                p.order = i;
                p.conns = {value.conns.data() + i, 1};
                ConnItem& c = value.conns[i];
                c.pid = p.group.pid();
                c.flowGeneration = 1000 + i;
                IpAddr local{}, remote{};
                local.family = remote.family = AF_INET;
                remote.b[0] = 192; remote.b[1] = 0; remote.b[2] = 2; remote.b[3] = 1;
                c.key = MakeFlowKey(Proto::Tcp, local, remote, static_cast<uint16_t>(40000 + i), 443);
            }
            return value;
        };
        const auto expect = [&](std::initializer_list<size_t> indices) {
            app.RebuildRows();
            const auto& rows = app.list_.rows();
            CheckTray(rows.size() == indices.size() * 2, "arrival order lost process or connection rows");
            size_t row = 0;
            for (size_t i : indices) {
                const ProcItem& p = app.snap_.procs[i];
                CheckTray(rows[row].isGroup && rows[row].key == MakeRowKey(p, nullptr) &&
                          !rows[row + 1].isGroup && rows[row + 1].groupRow == static_cast<int>(row) &&
                          rows[row + 1].key == MakeRowKey(p, &p.conns[0]),
                          "arrival order misplaced an EXE instance or detached its connection");
                row += 2;
            }
        };
        app.snap_ = snapshot(0);
        expect({});
        app.snap_ = snapshot(1);
        expect({0});
        app.snap_ = snapshot(2);
        expect({0, 1});
        app.snap_ = snapshot(4);
        app.snap_.procs[1].path = app.snap_.procs[0].path;
        app.snap_.procs[1].pathInfo = app.snap_.procs[0].pathInfo;
        expect({0, 1, 2, 3});
        app.snap_ = snapshot(10);
        expect({0, 2, 6, 1, 7, 3, 4, 5, 8, 9});
        expect({0, 2, 6, 1, 7, 3, 4, 5, 8, 9});
        app.list_.Select(8);
        app.selKey_ = app.list_.rows()[8].key;
        app.selValid_ = true;
        app.sortCol_ = ColPid;
        app.sortAsc_ = true;
        expect({8, 0, 1, 2, 3, 4, 5, 6, 7, 9});
        CheckTray(app.list_.Selected() == 16, "PID sorting lost the selected grouped instance");
        app.ResetSort();
        expect({0, 2, 6, 1, 7, 3, 4, 5, 8, 9});
        CheckTray(app.list_.Selected() == 8, "arrival sorting lost the selected EXE instance");
        app.filterText_ = L"First";
        expect({0, 2, 6, 8, 9});
        app.filterText_.clear();
        app.sortCol_ = ColRemote;
        expect({0, 1, 2, 3, 4, 5, 6, 7, 8, 9});
        app.sortCol_ = kSortProcessTree;
        expect({0, 1, 2, 3, 4, 5, 6, 7, 8, 9});
        app.ResetSort();
        app.expandedByDefault_ = expanded;
        std::cout << "arrival order: EXE paths, case, new PIDs, unknown owners, connections, filter and other sort modes passed\n";
    }

    static void Test() {
        App app;
        app.inst_ = GetModuleHandleW(nullptr);
        WNDCLASSW wc{};
        wc.lpfnWndProc = HostProc;
        wc.hInstance = app.inst_;
        wc.lpszClassName = L"FirewallXTrayStorageTests";
        CheckTray(RegisterClassW(&wc) != 0, "could not register tray storage host");
        app.hwnd_ = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, L"", WS_OVERLAPPEDWINDOW,
                                   -30000, -30000, 1200, 400,
                                   nullptr, nullptr, app.inst_, &app);
        struct Cleanup {
            App& app;
            ~Cleanup() {
                app.list_.Destroy();
                if (app.hwnd_) DestroyWindow(app.hwnd_);
            }
        } cleanup{app};
        CheckTray(app.hwnd_ && app.list_.Create(app.hwnd_, app.inst_, kListId),
                  "could not create tray storage list");
        app.status_ = CreateWindowExW(0, STATUSCLASSNAMEW, nullptr, WS_CHILD | WS_VISIBLE,
                                      0, 0, 0, 0, app.hwnd_, nullptr, app.inst_, nullptr);
        CheckTray(app.status_ != nullptr, "could not create tray storage status bar");
        TestOpenRules(app);
        TestDropFiles(app);
        TestCopyShortcut(app);

        // Explorer может ещё не создать значок, но автозапуск не должен показывать окно.
        app.ShowAtStartup(SW_SHOWNOACTIVATE, true);
        CheckTray(!IsWindowVisible(app.hwnd_) && app.rowsReleased_,
                  "autostart showed the window or kept the display active");
        app.ShowAtStartup(SW_SHOWNOACTIVATE, false);
        CheckTray(app.WindowShown(), "manual startup did not show the window");
        TestBlacklistReason(app);
        TestPreferredInterfaceReason(app);
        TestProcessTree(app);
        TestNaturalProcessOrder(app);

        // Фильтр, сортировка и ручное раскрытие должны пережить освобождение строк.
        app.filterText_ = L"192.0.2";
        app.sortCol_ = ColRemote;
        app.sortAsc_ = false;
        const uint64_t process = ProcIdentity(GetCurrentProcessId(), false);
        app.expansionOverrides_.insert(process);
        Apply(app, FullSnapshot({11, 22, 33}));
        CheckTray(app.list_.rows().size() == 4, "initial expanded rows were not built");
        DebugCounters::Snapshot debug;
        app.ReadDebugCounters(debug);
        CheckTray(debug.values[DebugCounters::SnapshotProcesses] == 1 &&
                  debug.values[DebugCounters::SnapshotConnections] == 3 &&
                  debug.values[DebugCounters::TreeRows] == 4 &&
                  debug.values[DebugCounters::ExpansionOverrides] == 1,
                  "UI diagnostics returned incorrect collection sizes");
        const auto selectedConnection = std::find_if(app.snap_.conns.begin(), app.snap_.conns.end(),
            [](const ConnItem& connection) { return connection.flowGeneration == 33; });
        CheckTray(selectedConnection != app.snap_.conns.end(), "initial selected connection is missing");
        const TreeList::RowKey key = MakeRowKey(app.snap_.procs[0], selectedConnection);

        constexpr size_t peakRows = 20001;
        constexpr int selectedIndex = 10000;
        std::weak_ptr<const std::wstring> oldLabel;
        std::weak_ptr<const ProcessIcon> oldIcon;
        {
            std::vector<TreeList::Row> rows(peakRows);
            rows[0].isGroup = rows[0].expanded = true;
            rows[0].key.group = TrafficGroupKey::Host(GetCurrentProcessId());
            rows[0].col[ColProcess] = L"tray-memory-test.exe";
            rows[0].path.assign(100000, L'p');
            for (size_t i = 1; i < rows.size(); ++i) {
                rows[i].key.group = TrafficGroupKey::Host(GetCurrentProcessId());
                rows[i].groupRow = 0;
                rows[i].col[ColRemote] = L"192.0.2.10:" + std::to_wstring(i);
            }
            rows[selectedIndex].key = key;
            rows[selectedIndex].ruleName.assign(100000, L'r');
            auto label = std::make_shared<const std::wstring>(100000, L'd');
            auto icon = std::make_shared<const ProcessIcon>(nullptr, 16);
            rows[selectedIndex].tlsDomainLabel = label;
            rows[0].icon = icon;
            oldLabel = label;
            oldIcon = icon;
            app.list_.SetRows(std::move(rows));
        }
        app.list_.Select(selectedIndex);
        StorageTestAccess::FillTextCopies(app.list_, selectedIndex);
        ShowWindow(app.hwnd_, SW_HIDE);
        StorageTestAccess::CheckReleased(app.list_);
        CheckTray(oldLabel.expired() && oldIcon.expired(),
                  "hidden rows retained their nested text or icon owner");
        CheckTray(app.rowsReleased_ && !app.snap_.displayReady &&
                  !app.GetSelection().valid && app.connectionText_.size() == 0 &&
                  app.selValid_ && app.selKey_ == key,
                  "hiding did not save only the selection key or disable stale commands");
        for (int pass = 0; pass < 1000; ++pass) app.SetMonitorDisplay(false);
        CheckTray(app.selValid_ && app.selKey_ == key,
                  "repeated hidden ticks erased the saved selection");

        Snapshot summary;
        summary.procs.reset(1);
        summary.procs[0].group = TrafficGroupKey::Host(GetCurrentProcessId());
        summary.connCount = 3;
        StorageTestAccess::Publish(app.monitor_, std::move(summary));
        CheckTray(!app.ApplyMonitorSnapshot(), "tray summary rebuilt display rows");
        // Полный снимок мог закончить строиться одновременно со скрытием окна.
        StorageTestAccess::Publish(app.monitor_, FullSnapshot({11, 22, 33}));
        CheckTray(!app.ApplyMonitorSnapshot(), "late full snapshot rebuilt a hidden list");
        StorageTestAccess::CheckReleased(app.list_);
        CheckTray(app.selValid_ && app.selKey_ == key,
                  "hidden snapshot publication erased the saved selection");

        ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
        app.RebuildRows();
        StorageTestAccess::CheckReleased(app.list_);
        CheckTray(!app.GetSelection().valid, "stale commands were enabled before a fresh snapshot");
        Apply(app, FullSnapshot({1, 11, 22, 33, 44}));
        CheckSelection(app, key);
        CheckTray(app.list_.Selected() != selectedIndex &&
                  app.filterText_ == L"192.0.2" && app.sortCol_ == ColRemote &&
                  !app.sortAsc_ && app.IsProcessExpanded(process),
                  "restoring changed the view settings or used the old numeric index");

        // Готовый старый снимок нельзя применить после быстрого скрытия и возврата.
        StorageTestAccess::Publish(app.monitor_, FullSnapshot({1, 11, 22, 33, 44}));
        ShowWindow(app.hwnd_, SW_HIDE);
        ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
        CheckTray(!app.ApplyMonitorSnapshot(), "restoring applied a pre-hide full snapshot");
        StorageTestAccess::CheckReleased(app.list_);

        // Исчезнувшее соединение и новый экземпляр того же tuple не наследуют выделение.
        Snapshot replaced = FullSnapshot({1, 11, 22, 33, 44});
        replaced.conns[3].flowGeneration = 333;
        Apply(app, std::move(replaced));
        CheckNoSelection(app);

        // Обычное сворачивание через WM_SIZE использует тот же путь очистки.
        app.list_.Select(1);
        const TreeList::RowKey minimizedKey = app.list_.rows()[1].key;
        ShowWindow(app.hwnd_, SW_SHOWMINNOACTIVE);
        CheckTray(IsIconic(app.hwnd_) != FALSE, "test window was not minimized");
        StorageTestAccess::CheckReleased(app.list_);
        ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
        CheckTray(!IsIconic(app.hwnd_), "test window was not restored");
        Snapshot restored = FullSnapshot({1, 11, 22, 33, 44});
        restored.conns[3].flowGeneration = 333;
        Apply(app, std::move(restored));
        CheckSelection(app, minimizedKey);

        app.list_.Select(0);
        const TreeList::RowKey groupKey = app.list_.rows()[0].key;
        ShowWindow(app.hwnd_, SW_HIDE);
        ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
        Apply(app, FullSnapshot({11, 22, 33}));
        CheckTray(app.list_.Selected() == 0 && app.list_.rows()[0].key == groupKey &&
                  app.GetSelection().valid && app.GetSelection().isGroup,
                  "restoring lost the selected process group");

        ListView_SetItemState(app.list_.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        ShowWindow(app.hwnd_, SW_HIDE);
        ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
        Apply(app, FullSnapshot({11, 22, 33}));
        CheckNoSelection(app);

        // Пустой первый снимок после возврата окончательно снимает старый ключ.
        app.list_.Select(1);
        ShowWindow(app.hwnd_, SW_HIDE);
        ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
        Snapshot empty;
        empty.displayReady = true;
        Apply(app, std::move(empty));
        CheckNoSelection(app);
        Apply(app, FullSnapshot({11, 22, 33}));
        CheckNoSelection(app);

        for (int pass = 0; pass < 20; ++pass) {
            app.list_.Select(1);
            const TreeList::RowKey saved = app.list_.rows()[1].key;
            ShowWindow(app.hwnd_, SW_HIDE);
            app.SetMonitorDisplay(false);
            StorageTestAccess::CheckReleased(app.list_);
            ShowWindow(app.hwnd_, SW_SHOWNOACTIVATE);
            Apply(app, FullSnapshot({11, 22, 33}));
            CheckSelection(app, saved);
        }
        std::cout << "tray row storage: peak=" << peakRows
                  << ", hidden capacity=0, selection restored by key\n";
    }
};
} // namespace

int wmain(int argc, wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    HRESULT com = E_FAIL;
    try {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        CheckTray(SUCCEEDED(com), "could not initialize COM");
        INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_WIN95_CLASSES | ICC_INTERNET_CLASSES};
        CheckTray(InitCommonControlsEx(&controls) != FALSE, "could not initialize common controls");
        WSADATA wsa{};
        CheckTray(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "could not initialize Winsock");
        std::wstring error;
        CheckTray(Settings::Open(L":memory:", error), "could not open isolated test settings");
        SetUiLang(UiLang::English);
        TestInstructionDialog(L"Первая строка\r\n" + std::wstring(70000, L'x') + L"\r\nEnd");
        for (int i = 1; i < argc; ++i) {
            std::wstring text;
            CheckTray(ReadInstructionFile(argv[i], text) == ERROR_SUCCESS && !text.empty(),
                      "could not read supplied instruction");
            TestInstructionDialog(text);
        }
        AppStorageTestAccess::TestGeoIpRows();
        AppStorageTestAccess::TestRuleTemplates();
        AppStorageTestAccess::Test();
        StorageTestAccess::TestTrafficGroupRows();
        StorageTestAccess::TestParentTooltip();
    StorageTestAccess::TestDebugCounters();
        TestDebugWindow();
        TestSettingsNdis();
        AppStorageTestAccess::TestSocksEndSession();
        Settings::Close();
        Ui::ReleaseFonts();
        WSACleanup();
        CoUninitialize();
        std::cout << "tray storage tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        Settings::Close();
        if (SUCCEEDED(com)) CoUninitialize();
        return 1;
    }
}
