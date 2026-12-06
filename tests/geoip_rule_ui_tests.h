#pragma once
#include "geoip_fixture.h"

namespace {
AddrItem UiGeoAddress(std::wstring_view token) {
    AddrItem value;
    Require(AddrItem::ParseGeoToken(token, value), "invalid GeoIP UI fixture condition");
    return value;
}

struct GeoPickerProbe {
    static inline GeoPickerProbe* active = nullptr;
    bool missing = false, inspected = false;
    std::string error;

    void Check(bool value, const char* message) {
        if (!value && error.empty()) error = message;
    }
    static std::wstring Text(HWND window) {
        const int count = GetWindowTextLengthW(window);
        std::wstring text(static_cast<size_t>(count) + 1, L'\0');
        GetWindowTextW(window, text.data(), count + 1);
        text.resize(static_cast<size_t>(count));
        return text;
    }
    static void SelectRow(HWND list, int row) {
        ListView_SetItemState(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_SetItemState(list, row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    void Inspect(HWND dialog) {
        inspected = true;
        const HWND list = GetDlgItem(dialog, 169), combo = GetDlgItem(dialog, 174);
        for (int id : {156, 157, 158, 159}) {
            const HWND radio = GetDlgItem(dialog, id);
            Check(radio && IsWindowVisible(radio), "GeoIP address mode is missing");
            HDC dc = GetDC(radio);
            const auto oldFont = SelectObject(dc, reinterpret_cast<HFONT>(SendMessageW(radio, WM_GETFONT, 0, 0)));
            const auto label = Text(radio);
            SIZE extent{};
            GetTextExtentPoint32W(dc, label.c_str(), static_cast<int>(label.size()), &extent);
            RECT bounds{};
            GetClientRect(radio, &bounds);
            Ui::Metrics metrics;
            metrics.dpi = GetDpiForWindow(dialog);
            Check(extent.cx + metrics.Sc(22) <= bounds.right,
                  "translated GeoIP radio caption does not fit its control");
            SelectObject(dc, oldFont);
            ReleaseDC(radio, dc);
        }
        if (!missing) {
            const uint32_t values[] = {0x4155, 0x4341, 13335, 15169};
            for (int id = 156; id <= 159; ++id) {
                SendMessageW(GetDlgItem(dialog, id), BM_CLICK, 0, 0);
                Check(IsWindowVisible(combo) && !IsWindowVisible(GetDlgItem(dialog, 164)) &&
                      !IsWindowVisible(GetDlgItem(dialog, 168)), "GeoIP mode did not replace the address input");
                for (int other = 156; other <= 163; ++other)
                    Check((SendMessageW(GetDlgItem(dialog, other), BM_GETCHECK, 0, 0) == BST_CHECKED) ==
                          (other == id), "address mode radios are not mutually exclusive");
                Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == 1 &&
                      static_cast<uint32_t>(SendMessageW(combo, CB_GETITEMDATA, 0, 0)) == values[id - 156],
                      "GeoIP picker mixed address families or values");
                if (id >= 158)
                    Check(Text(combo).find(id == 158 ? L"Cloudflare, Inc." : L"Google LLC") != std::wstring::npos,
                          "ASN picker omitted its organization");
                else
                    Check(Text(combo) == LocalizedCountryName(static_cast<uint16_t>(values[id - 156])) &&
                          Text(combo) != (id == 156 ? L"AU" : L"CA"),
                          "country picker did not display a localized country name");
                SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(170, BN_CLICKED), 0);
                Check(ListView_GetItemCount(list) == id - 155, "GeoIP picker did not add a condition");
            }
            SendMessageW(combo, CB_SETCURSEL, static_cast<WPARAM>(-1), 0);
            SetWindowTextW(combo, L"AS4294967295");
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_EDITCHANGE), 0);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(170, BN_CLICKED), 0);
            Check(ListView_GetItemCount(list) == 5, "manual 32-bit ASN was not added");
            SelectRow(list, 4);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(171, BN_CLICKED), 0);
            Check(Text(combo) == L"AS4294967295", "editing lost an ASN not present in the catalog");
            const auto filter = [&](const wchar_t* text, bool found) {
                SetWindowTextW(combo, text);
                SendMessageW(combo, CB_SETEDITSEL, 0, MAKELPARAM(1, 3));
                SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_EDITCHANGE), 0);
                Check(Text(combo) == text, "ASN filtering replaced the typed search text");
                Check(static_cast<DWORD>(SendMessageW(combo, CB_GETEDITSEL, 0, 0)) == MAKELONG(1, 3),
                      "ASN filtering moved the edit selection");
                Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == (found ? 1 : 0),
                      "ASN filter did not narrow the list by number or organization");
                Check(SendMessageW(combo, CB_GETCURSEL, 0, 0) == CB_ERR,
                      "ASN filter implicitly selected a different ASN");
                if (found) {
                    Check(SendMessageW(combo, CB_GETITEMDATA, 0, 0) == 15169,
                          "ASN filter lost the catalog value or mixed IP families");
                    Check(SendMessageW(combo, CB_GETDROPPEDSTATE, 0, 0) != FALSE,
                          "ASN filter did not show its results while typing");
                }
            };
            filter(L"gOoG", true);
            filter(L"516", true);
            filter(L"as151", true);
            filter(L"cloudflare", false);
            filter(L"AS64512", false);
            SetWindowTextW(combo, L"");
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_EDITCHANGE), 0);
            Check(Text(combo).empty() && SendMessageW(combo, CB_GETCOUNT, 0, 0) == 1,
                  "clearing the ASN search did not restore the catalog");
            filter(L"gOoG", true);
            SendMessageW(combo, CB_SETCURSEL, 0, 0);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_SELCHANGE), 0);
            Check(Text(combo).find(L"Google LLC") != std::wstring::npos &&
                  SendMessageW(combo, CB_GETITEMDATA, SendMessageW(combo, CB_GETCURSEL, 0, 0), 0) == 15169,
                  "selecting a filtered ASN lost its number or organization");
            filter(L"no matching organization", false);
            SelectRow(list, 3);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(171, BN_CLICKED), 0);
            Check(Text(combo).find(L"Google LLC") != std::wstring::npos &&
                  SendMessageW(combo, CB_GETCOUNT, 0, 0) == 1,
                  "editing an ASN did not clear the previous search filter");
            SelectRow(list, 4);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(171, BN_CLICKED), 0);
            SetWindowTextW(combo, L"AS64512");
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_EDITCHANGE), 0);
        } else {
            for (int row = 0; row < 2; ++row) {
                NMLVCUSTOMDRAW draw{};
                draw.nmcd.hdr = {list, 169, NM_CUSTOMDRAW};
                draw.nmcd.dwDrawStage = CDDS_ITEMPREPAINT;
                draw.nmcd.dwItemSpec = row;
                SendMessageW(dialog, WM_NOTIFY, 169, reinterpret_cast<LPARAM>(&draw));
                Check(draw.clrText == Ui::DialogPalette().block, "missing GeoIP database did not color an address red");
            }
            SelectRow(list, 0);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(171, BN_CLICKED), 0);
            Check(Text(combo) == LocalizedCountryName(0x4155) && SendMessageW(combo, CB_GETCOUNT, 0, 0) == 1,
                  "missing database lost a saved localized country value");
            Check(Text(GetDlgItem(dialog, 173)).find(L"geoipv4.bin") != std::wstring::npos,
                  "missing GeoIP database is not identified in the hint");
            SetWindowTextW(combo, L"DE");
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_EDITCHANGE), 0);
        }
        wchar_t countryText[512]{};
        ListView_GetItemText(list, 0, 0, countryText, static_cast<int>(std::size(countryText)));
        Check(*countryText != L'\0', "virtual address list omitted a localized country name");
        CharUpperBuffW(countryText, lstrlenW(countryText));
        LVFINDINFOW find{};
        find.flags = LVFI_STRING;
        find.psz = countryText;
        Check(ListView_FindItem(list, -1, &find) == 0,
              "address list search does not ignore the case of localized country names");
        PostMessageW(dialog, WM_COMMAND, IDOK, 0);
    }
    static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
        const HWND dialog = Ui::ModalWindow();
        if (!dialog || !active) return;
        KillTimer(nullptr, timer);
        active->Inspect(dialog);
    }
};

struct GeoAsnSearchProbe {
    static inline GeoAsnSearchProbe* active = nullptr;
    static LRESULT CALLBACK CountRebuilds(HWND window, UINT message, WPARAM wp, LPARAM lp,
                                         UINT_PTR, DWORD_PTR data) {
        if (message == CB_RESETCONTENT) ++*reinterpret_cast<unsigned*>(data);
        return DefSubclassProc(window, message, wp, lp);
    }
    bool inspected = false;
    std::string error;

    void Check(bool value, const char* message) {
        if (!value && error.empty()) error = message;
    }
    void Inspect(HWND dialog) {
        inspected = true;
        const HWND combo = GetDlgItem(dialog, 174);
        COMBOBOXINFO info{sizeof(info)};
        Check(GetComboBoxInfo(combo, &info) != FALSE && info.hwndItem,
              "cannot find the ASN search edit control");
        for (int mode : {158, 159}) {
            SendMessageW(GetDlgItem(dialog, mode), BM_CLICK, 0, 0);
            Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == 2, "ASN search fixture catalog is incomplete");
            Check(SendMessageW(combo, CB_GETITEMDATA, 0, 0) == 2 &&
                  SendMessageW(combo, CB_GETITEMDATA, 1, 0) == 10,
                  "displayed ASN rows are not in numeric order (AS2 before AS10)");
            const auto type = [&](const wchar_t* text, int count) {
                SetFocus(info.hwndItem);
                SendMessageW(info.hwndItem, EM_SETSEL, 0, -1);
                SendMessageW(info.hwndItem, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text));
                Check(GeoPickerProbe::Text(combo) == text, "native typing changed the ASN search text");
                Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == count,
                      "native typing did not filter the ASN list");
                for (int row = 1; row < count; ++row)
                    Check(static_cast<uint32_t>(SendMessageW(combo, CB_GETITEMDATA, row - 1, 0)) <
                          static_cast<uint32_t>(SendMessageW(combo, CB_GETITEMDATA, row, 0)),
                          "ASN filtering or clearing the filter changed numeric row order");
                Check(SendMessageW(combo, CB_GETCURSEL, 0, 0) == CB_ERR,
                      "native ASN typing selected a result without confirmation");
            };
            unsigned rebuilds = 0;
            SetWindowSubclass(combo, CountRebuilds, 0, reinterpret_cast<DWORD_PTR>(&rebuilds));
            type(L"aS", 2);
            type(L"AS", 2);
            type(L"", 2);
            Check(rebuilds == 0, "unchanged ASN results rebuilt the native list");
            type(L"gOoG", 1);
            Check(rebuilds == 1, "changed ASN results did not rebuild the list once");
            type(L"GOOG", 1);
            Check(rebuilds == 1, "changing only ASN search case rebuilt identical results");
            RemoveWindowSubclass(combo, CountRebuilds, 0);
            const auto cursorCount = [] {
                const int count = ShowCursor(TRUE);
                ShowCursor(FALSE);
                return count;
            };
            const int visibility = cursorCount();
            const HWND capture = GetCapture();
            const HCURSOR previousCursor = GetCursor();
            for (const LPARAM position : {MAKELPARAM(6, 6), MAKELPARAM(-8, -8)}) {
                // Edit скрывает указатель после печати; захваченная мышь не вызывает WM_SETCURSOR.
                SetCursor(nullptr);
                SendMessageW(info.hwndList, WM_MOUSEMOVE, 0, position);
                Check(GetCursor() == LoadCursorW(nullptr, IDC_ARROW),
                      "ASN popup mouse movement did not restore the hidden pointer");
                Check(cursorCount() == visibility && GetCapture() == capture,
                      "ASN pointer recovery changed the visibility counter or mouse capture");
            }
            SetCursor(previousCursor);
            type(L"10", 1);
            type(mode == 158 ? L"IPv6" : L"IPv4", 0);
            type(L"No such organization", 0);
            type(L"", 2);
            type(L"  AS1  ", 1);
            Check(SendMessageW(combo, CB_GETITEMDATA, 0, 0) == 10,
                  "filtering changed the selected ASN catalog value");
            SendMessageW(combo, CB_SETCURSEL, 0, 0);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_SELCHANGE), 0);
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(170, BN_CLICKED), 0);
            Check(ListView_GetItemCount(GetDlgItem(dialog, 169)) == mode - 157,
                  "a selected filtered ASN was not added to the rule");
        }
        PostMessageW(dialog, WM_COMMAND, IDOK, 0);
    }
    static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
        const HWND dialog = Ui::ModalWindow();
        if (!dialog || !active) return;
        KillTimer(nullptr, timer);
        active->Inspect(dialog);
    }
};

GeoIpFixture::Bytes GeoSearchFixture(unsigned version) {
    // В файле AS10 идёт раньше AS2; в окне должен быть обратный, числовой порядок.
    auto bytes = GeoIpFixture::Fixture(version, version == 4
        ? "AU, AS10, Google IPv4" : "CA, AS10, Google IPv6");
    const std::string_view second = version == 4 ? "DE, AS2, Cloudflare IPv4" : "JP, AS2, Cloudflare IPv6";
    const size_t ipSize = version == 4 ? 4 : 16;
    const uint32_t offset = GeoIpFormat::Read32(bytes.data() + 20);
    GeoIpFormat::Write32(bytes.data() + GeoIpFormat::HeaderSize + GeoIpFormat::IndexSize + 2 * ipSize + 4, offset);
    GeoIpFormat::Write32(bytes.data() + 20, offset + static_cast<uint32_t>(second.size()) + 1);
    bytes.insert(bytes.end(), second.begin(), second.end());
    bytes.push_back(0);
    return bytes;
}

GeoIpFixture::Bytes GeoScrollFixture(unsigned version) {
    constexpr uint32_t count = 100000;
    const size_t ipSize = version == 4 ? 4 : 16, stride = ipSize + 4;
    const size_t entries = GeoIpFormat::HeaderSize + GeoIpFormat::IndexSize;
    const size_t strings = entries + count * stride;
    GeoIpFixture::Bytes bytes(strings + 1);
    std::memcpy(bytes.data(), GeoIpFormat::Magic, sizeof(GeoIpFormat::Magic));
    GeoIpFormat::Write32(bytes.data() + 8, GeoIpFormat::Version);
    GeoIpFormat::Write32(bytes.data() + 12, version);
    GeoIpFormat::Write32(bytes.data() + 16, count);
    GeoIpFormat::Write32(bytes.data() + 24, GeoIpFormat::IndexCount);
    for (uint32_t prefix = 0; prefix < GeoIpFormat::IndexCount; ++prefix)
        GeoIpFormat::Write32(bytes.data() + GeoIpFormat::HeaderSize + static_cast<size_t>(prefix) * 4,
            static_cast<uint32_t>(std::min<uint64_t>(count - 1, static_cast<uint64_t>(prefix) << 16)));
    for (uint32_t i = 0; i < count; ++i) {
        auto* entry = bytes.data() + entries + i * stride;
        for (unsigned byte = 0; byte < 4; ++byte)
            entry[byte] = static_cast<uint8_t>(i >> (24 - 8 * byte));
        GeoIpFormat::Write32(entry + ipSize, static_cast<uint32_t>(bytes.size() - strings));
        const std::string label = "AU, AS" + std::to_string(i + 1) +
            (i == 70000 ? ", Unique scroll match" : ", Scroll test");
        bytes.insert(bytes.end(), label.begin(), label.end());
        bytes.push_back(0);
    }
    GeoIpFormat::Write32(bytes.data() + 20, static_cast<uint32_t>(bytes.size() - strings));
    return bytes;
}

struct GeoScrollProbe {
    static inline GeoScrollProbe* active = nullptr;
    bool inspected = false;
    std::string error;
    void Check(bool value, const char* message) {
        if (!value && error.empty()) error = message;
    }
    void Inspect(HWND dialog) {
        inspected = true;
        const HWND combo = GetDlgItem(dialog, 174);
        COMBOBOXINFO info{sizeof(info)};
        Check(GetComboBoxInfo(combo, &info) != FALSE && info.hwndList,
              "cannot find the ASN popup for scrolling");
        for (int mode : {158, 159}) {
            SendMessageW(GetDlgItem(dialog, mode), BM_CLICK, 0, 0);
            Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == 100000,
                  "large ASN catalog does not contain 100000 rows");
            SendMessageW(combo, CB_SHOWDROPDOWN, TRUE, 0);
            const auto text = GeoPickerProbe::Text(combo);
            const LRESULT selected = SendMessageW(combo, CB_GETCURSEL, 0, 0);
            SCROLLINFO scroll{sizeof(scroll), SIF_RANGE | SIF_PAGE};
            Check(GetScrollInfo(info.hwndList, SB_VERT, &scroll) && scroll.nMax == 99999,
                  "large ASN popup has an incorrect scrollbar range");
            const int last = scroll.nMax - static_cast<int>(scroll.nPage) + 1;
            for (int code : {SB_THUMBTRACK, SB_THUMBPOSITION}) {
                for (int row : {0, 32767, 32768, 65535, 65536, 70000, 90000, last}) {
                    // Без настоящего перетаскивания nTrackPos равен установленной позиции.
                    // Сообщение содержит лишь младшие 16 бит, как при движении бегунка.
                    SendMessageW(combo, CB_SETTOPINDEX, static_cast<WPARAM>(row), 0);
                    SCROLLINFO track{sizeof(track), SIF_TRACKPOS};
                    Check(GetScrollInfo(info.hwndList, SB_VERT, &track) && track.nTrackPos == row,
                          "could not prepare a full-width ASN scrollbar position");
                    SendMessageW(info.hwndList, WM_VSCROLL, MAKEWPARAM(code, static_cast<WORD>(row)), 0);
                    Check(SendMessageW(combo, CB_GETTOPINDEX, 0, 0) == row,
                          "ASN thumb scrolling truncated the position at the 65536-row boundary");
                    Check(GeoPickerProbe::Text(combo) == text &&
                          SendMessageW(combo, CB_GETCURSEL, 0, 0) == selected,
                          "ASN thumb scrolling changed the edit text or selected value");
                }
            }
            SendMessageW(combo, CB_SETTOPINDEX, 70000, 0);
            SendMessageW(info.hwndList, WM_VSCROLL, SB_LINEDOWN, 0);
            Check(SendMessageW(combo, CB_GETTOPINDEX, 0, 0) == 70001,
                  "ASN scrollbar down arrow stopped working");
            SendMessageW(info.hwndList, WM_VSCROLL, SB_LINEUP, 0);
            Check(SendMessageW(combo, CB_GETTOPINDEX, 0, 0) == 70000,
                  "ASN scrollbar up arrow stopped working");
            SendMessageW(info.hwndList, WM_VSCROLL, SB_PAGEUP, 0);
            Check(SendMessageW(combo, CB_GETTOPINDEX, 0, 0) < 70000,
                  "ASN scrollbar page-up stopped working");
            SendMessageW(info.hwndList, WM_VSCROLL, SB_PAGEDOWN, 0);
            Check(SendMessageW(combo, CB_GETTOPINDEX, 0, 0) == 70000,
                  "ASN scrollbar page-down stopped working");
            SendMessageW(info.hwndList, WM_VSCROLL, SB_BOTTOM, 0);
            Check(SendMessageW(combo, CB_GETTOPINDEX, 0, 0) == last,
                  "ASN scrollbar cannot reach the last page");
            SendMessageW(info.hwndList, WM_VSCROLL, SB_TOP, 0);
            Check(SendMessageW(combo, CB_GETTOPINDEX, 0, 0) == 0,
                  "ASN scrollbar cannot return to the first page");
            SetWindowTextW(combo, L"Unique scroll match");
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_EDITCHANGE), 0);
            Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == 1 &&
                  SendMessageW(combo, CB_GETITEMDATA, 0, 0) == 70001,
                  "filtering a scrolled ASN catalog lost its matching row");
            SetWindowTextW(combo, L"");
            SendMessageW(dialog, WM_COMMAND, MAKEWPARAM(174, CBN_EDITCHANGE), 0);
            SendMessageW(combo, CB_SETTOPINDEX, 90000, 0);
            SendMessageW(info.hwndList, WM_VSCROLL, MAKEWPARAM(SB_THUMBTRACK, static_cast<WORD>(90000)), 0);
            Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == 100000 &&
                  SendMessageW(combo, CB_GETTOPINDEX, 0, 0) == 90000,
                  "clearing the ASN filter broke full-width scrollbar positions");
            SendMessageW(combo, CB_SHOWDROPDOWN, FALSE, 0);
        }
        PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
    }
    static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
        const HWND dialog = Ui::ModalWindow();
        if (!dialog || !active) return;
        KillTimer(nullptr, timer);
        active->Inspect(dialog);
    }
};

struct GeoCatalogLifetimeProbe {
    static inline GeoCatalogLifetimeProbe* active = nullptr;
    std::filesystem::path replacement;
    bool reopen = false, inspected = false;
    std::string error;
    void Check(bool value, const char* message) {
        if (!value && error.empty()) error = message;
    }
    static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
        const HWND dialog = Ui::ModalWindow();
        if (!dialog || !active) return;
        KillTimer(nullptr, timer);
        auto& probe = *active;
        probe.inspected = true;
        const HWND combo = GetDlgItem(dialog, 174);
        SendMessageW(GetDlgItem(dialog, 158), BM_CLICK, 0, 0);
        const uint32_t expected = probe.reopen ? 64512 : 13335;
        probe.Check(SendMessageW(combo, CB_GETCOUNT, 0, 0) == 1 &&
                    static_cast<uint32_t>(SendMessageW(combo, CB_GETITEMDATA, 0, 0)) == expected,
                    "a new address window inherited a previous window's ASN catalog");
        if (!probe.reopen) {
            probe.Check(GeoIp::Shared().OpenDirectory(probe.replacement.wstring()),
                        "cannot replace the lifetime-test database snapshot");
            SendMessageW(GetDlgItem(dialog, 156), BM_CLICK, 0, 0);
            probe.Check(SendMessageW(combo, CB_GETITEMDATA, 0, 0) == 0x4445,
                        "an unused country mode was loaded before its first request");
            SendMessageW(GetDlgItem(dialog, 158), BM_CLICK, 0, 0);
            probe.Check(SendMessageW(combo, CB_GETITEMDATA, 0, 0) == 13335 &&
                        GeoPickerProbe::Text(combo).find(L"Cloudflare") != std::wstring::npos,
                        "an open address window did not keep its own ASN strings");
        }
        PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
    }
};

struct GeoRuleColorProbe {
    static inline GeoRuleColorProbe* active = nullptr;
    bool list = false, v4Missing = false, v6Missing = false, conditionOn = true;
    bool inspected = false, correct = true;
    static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
        const HWND dialog = Ui::ModalWindow();
        if (!dialog || !active) return;
        KillTimer(nullptr, timer);
        auto& probe = *active;
        probe.inspected = true;
        const int id = probe.list ? 400 : 300;
        const HWND view = GetDlgItem(dialog, id);
        for (int row = 0; row < ListView_GetItemCount(view); ++row) {
            bool expected = probe.conditionOn && (probe.v4Missing || probe.v6Missing);
            if (!probe.list) {
                wchar_t label[256]{};
                ListView_GetItemText(view, row, 0, label, static_cast<int>(std::size(label)));
                if (LoadStringRes(IDS_COND_REMOTE_ADDR) == label) expected = probe.conditionOn && probe.v4Missing;
                else if (LoadStringRes(IDS_COND_LOCAL_ADDR) == label) expected = probe.conditionOn && probe.v6Missing;
                else continue;
            }
            for (const bool selected : {false, true}) {
                ListView_SetItemState(view, row, selected ? LVIS_SELECTED : 0, LVIS_SELECTED);
                NMLVCUSTOMDRAW draw{};
                draw.nmcd.hdr = {view, static_cast<UINT_PTR>(id), NM_CUSTOMDRAW};
                draw.nmcd.dwDrawStage = CDDS_ITEMPREPAINT | CDDS_SUBITEM;
                draw.nmcd.dwItemSpec = row;
                draw.nmcd.hdc = GetDC(view);
                draw.iSubItem = 1;
                draw.clrText = RGB(1, 2, 3);
                SendMessageW(dialog, WM_NOTIFY, id, reinterpret_cast<LPARAM>(&draw));
                probe.correct = probe.correct && ((draw.clrText == Ui::DialogPalette().block) == expected);
                ReleaseDC(view, draw.nmcd.hdc);
            }
        }
        PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
    }
};

void TestGeoIpRuleEditors() {
    GeoIpFixture::FixtureDir dir;
    const auto both = dir.path / L"both", only4 = dir.path / L"only4", only6 = dir.path / L"only6";
    const auto search = dir.path / L"search", fresh = dir.path / L"fresh", scroll = dir.path / L"scroll";
    for (const auto& folder : {both, only4, only6, search, fresh, scroll}) std::filesystem::create_directory(folder);
    GeoIpFixture::WriteFile(scroll / L"geoipv4.bin", GeoScrollFixture(4));
    GeoIpFixture::WriteFile(scroll / L"geoipv6.bin", GeoScrollFixture(6));
    GeoIpFixture::WriteFile(fresh / L"geoipv4.bin", GeoIpFixture::Fixture(4, "DE, AS64512, Fresh catalog"));
    GeoIpFixture::WriteFile(search / L"geoipv4.bin", GeoSearchFixture(4));
    GeoIpFixture::WriteFile(search / L"geoipv6.bin", GeoSearchFixture(6));
    for (const auto& folder : {both, only4})
        GeoIpFixture::WriteFile(folder / L"geoipv4.bin", GeoIpFixture::Fixture(4));
    for (const auto& folder : {both, only6})
        GeoIpFixture::WriteFile(folder / L"geoipv6.bin", GeoIpFixture::Fixture(6, "CA, AS15169, Google LLC"));
    const HINSTANCE instance = GetModuleHandleW(nullptr);
    auto& db = GeoIp::Shared();
    const UiLang original = CurrentUiLang();
    size_t count = 0;
    const auto* languages = UiLangs(count);
    Require(db.OpenDirectory(scroll.wstring()), "cannot open large ASN scrolling fixtures");
    for (UiLang language : {UiLang::Russian, UiLang::Arabic}) {
        SetUiLang(language);
        GeoScrollProbe probe;
        GeoScrollProbe::active = &probe;
        std::vector<AddrItem> addresses;
        const auto timer = SetTimer(nullptr, 0, 20, GeoScrollProbe::Tick);
        Require(timer != 0, "cannot start ASN scrollbar probe");
        const bool accepted = RuleDialogs::ChooseAddresses(nullptr, instance, nullptr, addresses);
        KillTimer(nullptr, timer);
        GeoScrollProbe::active = nullptr;
        Require(!accepted && probe.inspected && probe.error.empty(), probe.error.empty()
            ? "ASN scrollbar probe did not close" : probe.error.c_str());
    }
    Require(db.OpenDirectory(both.wstring()), "cannot open catalog lifetime fixtures");
    for (const bool reopen : {false, true}) {
        GeoCatalogLifetimeProbe probe;
        probe.replacement = fresh;
        probe.reopen = reopen;
        GeoCatalogLifetimeProbe::active = &probe;
        std::vector<AddrItem> addresses;
        const auto timer = SetTimer(nullptr, 0, 20, GeoCatalogLifetimeProbe::Tick);
        Require(timer != 0, "cannot start catalog lifetime probe");
        const bool accepted = RuleDialogs::ChooseAddresses(nullptr, instance, nullptr, addresses);
        KillTimer(nullptr, timer);
        GeoCatalogLifetimeProbe::active = nullptr;
        Require(!accepted && probe.inspected && probe.error.empty(), probe.error.empty()
            ? "catalog lifetime probe did not close" : probe.error.c_str());
    }
    for (size_t i = 0; i < count; ++i) {
        SetUiLang(languages[i].lang);
        Require(db.OpenDirectory(both.wstring()), "cannot open GeoIP picker fixtures");
        GeoPickerProbe probe;
        GeoPickerProbe::active = &probe;
        std::vector<AddrItem> addresses;
        const UINT_PTR timer = SetTimer(nullptr, 0, 20, GeoPickerProbe::Tick);
        Require(timer != 0, "cannot start GeoIP picker probe");
        const bool accepted = RuleDialogs::ChooseAddresses(nullptr, instance, nullptr, addresses);
        KillTimer(nullptr, timer);
        GeoPickerProbe::active = nullptr;
        Require(probe.inspected && probe.error.empty() && accepted, probe.error.empty()
            ? "GeoIP picker did not accept its condition list" : probe.error.c_str());
        Require(addresses.size() == 5 && addresses[0].Token() == L"@COUNTRY4:AU" &&
                addresses[1].Token() == L"@COUNTRY6:CA" && addresses[2].Token() == L"@ASN4:13335" &&
                addresses[3].Token() == L"@ASN6:15169" && addresses[4].Token() == L"@ASN6:64512",
                "GeoIP picker failed to add or edit its conditions");
    }
    for (UiLang language : {UiLang::Russian, UiLang::English, UiLang::Arabic}) {
        SetUiLang(language);
        Require(db.OpenDirectory(search.wstring()), "cannot open native ASN search fixtures");
        GeoAsnSearchProbe searchProbe;
        GeoAsnSearchProbe::active = &searchProbe;
        std::vector<AddrItem> searchAddresses;
        const auto searchTimer = SetTimer(nullptr, 0, 20, GeoAsnSearchProbe::Tick);
        Require(searchTimer != 0, "cannot start native ASN search probe");
        const bool searchAccepted = RuleDialogs::ChooseAddresses(nullptr, instance, nullptr, searchAddresses);
        KillTimer(nullptr, searchTimer);
        GeoAsnSearchProbe::active = nullptr;
        Require(searchProbe.inspected && searchProbe.error.empty() && searchAccepted,
                searchProbe.error.empty() ? "native ASN search probe failed" : searchProbe.error.c_str());
        Require(searchAddresses.size() == 2 && searchAddresses[0].Token() == L"@ASN4:10" &&
                searchAddresses[1].Token() == L"@ASN6:10",
                "selecting a filtered ASN stored another number or IP family");
        db.OpenDirectory(dir.path.wstring());
        std::vector<AddrItem> addresses{UiGeoAddress(L"@COUNTRY4:AU"), UiGeoAddress(L"@ASN6:15169")};
        GeoPickerProbe picker;
        picker.missing = true;
        GeoPickerProbe::active = &picker;
        auto timer = SetTimer(nullptr, 0, 20, GeoPickerProbe::Tick);
        Require(timer != 0, "cannot start offline GeoIP picker probe");
        const bool accepted = RuleDialogs::ChooseAddresses(nullptr, instance, nullptr, addresses);
        KillTimer(nullptr, timer);
        GeoPickerProbe::active = nullptr;
        Require(picker.inspected && picker.error.empty() && accepted, picker.error.empty()
            ? "offline GeoIP picker failed" : picker.error.c_str());
        Require(addresses[0].Token() == L"@COUNTRY4:DE" && addresses[1].Token() == L"@ASN6:15169",
                "offline GeoIP editing lost a stored condition");
        for (const auto& folder : {both, only4, only6, dir.path}) {
            db.OpenDirectory(folder.wstring());
            for (const bool conditionOn : {false, true}) {
                Rule rule;
                rule.scope = RuleScope::Global;
                rule.conds = conditionOn ? CondRemoteAddr | CondLocalAddr : CondNone;
                rule.remoteAddrs = {UiGeoAddress(L"@COUNTRY4:AU")};
                rule.localAddrs = {UiGeoAddress(L"@ASN6:15169")};
                for (const bool list : {false, true}) {
                    GeoRuleColorProbe color;
                    color.list = list;
                    color.conditionOn = conditionOn;
                    color.v4Missing = !db.available(AF_INET);
                    color.v6Missing = !db.available(AF_INET6);
                    GeoRuleColorProbe::active = &color;
                    timer = SetTimer(nullptr, 0, 20, GeoRuleColorProbe::Tick);
                    Require(timer != 0, "cannot start GeoIP rule color probe");
                    if (list) {
                        RuleStore store;
                        store.ReplaceGlobals({rule});
                        AppRulesEditor::Run(nullptr, instance, store, L"", L"", true);
                    } else RuleEditor::Run(nullptr, instance, rule, true);
                    KillTimer(nullptr, timer);
                    GeoRuleColorProbe::active = nullptr;
                    Require(color.inspected && color.correct, "GeoIP rule/condition missing-family color is incorrect");
                }
            }
        }
    }
    db.OpenDirectory(dir.path.wstring());
    SetUiLang(original);
    std::cout << "GeoIP editors: localized countries, live ASN search, manual values, offline editing, colors, RTL and 34 languages passed\n";
}
} // namespace
