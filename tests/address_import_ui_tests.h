#pragma once
#include <commdlg.h>
#include <dlgs.h>

namespace {

struct AddressImportProbe {
    static inline AddressImportProbe* active = nullptr;
    HWND dialog = nullptr, picker = nullptr;
    std::wstring path;
    std::string error;
    bool load = false, cancelPicker = false, cancelEditor = false, done = false;
    unsigned stage = 0;
    ULONGLONG started = GetTickCount64();

    void Check(bool value, const char* message) {
        if (!value && error.empty()) error = message;
    }
    void InspectPaint(HWND link) {
        RECT client{};
        GetClientRect(link, &client);
        const int width = client.right, height = client.bottom;
        HDC source = GetDC(link);
        HDC dc = CreateCompatibleDC(source);
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = width;
        info.bmiHeader.biHeight = -height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        void* bits = nullptr;
        HBITMAP bitmap = CreateDIBSection(source, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
        Check(source && dc && bitmap && bits, "cannot inspect address import link painting");
        if (source && dc && bitmap && bits && width > 0 && height > 0) {
            const HGDIOBJ old = SelectObject(dc, bitmap);
            const uint32_t untouched = 0x00FF00FF;
            auto* pixels = static_cast<uint32_t*>(bits);
            std::fill_n(pixels, static_cast<size_t>(width) * height, untouched);
            Check(PrintWindow(link, dc, PW_CLIENTONLY) != FALSE,
                  "could not render address import link");
            GdiFlush();
            const std::vector<uint32_t> painted(pixels, pixels + static_cast<size_t>(width) * height);
            Check(std::none_of(painted.begin(), painted.end(), [untouched](uint32_t pixel) {
                return (pixel & 0xFFFFFF) == untouched;
            }), "address import link does not repaint its whole background");
            Check(std::any_of(painted.begin(), painted.end(), [first = painted.front()](uint32_t pixel) {
                return (pixel & 0xFFFFFF) != (first & 0xFFFFFF);
            }), "address import link was rendered without text");
            SendMessageW(link, WM_ERASEBKGND, reinterpret_cast<WPARAM>(dc), 0);
            GdiFlush();
            Check(std::equal(painted.begin(), painted.end(), pixels),
                  "address import link erases its text before repainting");
            SelectObject(dc, old);
        }
        if (bitmap) DeleteObject(bitmap);
        if (dc) DeleteDC(dc);
        if (source) ReleaseDC(link, source);
    }
    void Inspect() {
        const HWND link = GetDlgItem(dialog, 175);
        Check(link && IsWindowVisible(link), "address import link is missing");
        wchar_t caption[512]{};
        GetWindowTextW(link, caption, static_cast<int>(std::size(caption)));
        Check(std::wstring(caption) == L"<a>" + LoadStringRes(IDS_RDA_IMPORT_FILE) + L"</a>",
              "address import link is not localized or underlined");
        const LONG_PTR style = GetWindowLongPtrW(link, GWL_STYLE);
        Check((style & WS_TABSTOP) != 0,
              "address import link cannot be reached by keyboard");
        Check((style & LWS_RIGHT) == 0, "address import link is right-aligned");
        LITEM item{};
        item.mask = LIF_ITEMINDEX | LIF_STATE;
        item.stateMask = LIS_ENABLED;
        Check(SendMessageW(link, LM_GETITEM, 0, reinterpret_cast<LPARAM>(&item)) &&
              (item.state & LIS_ENABLED), "address import caption was not parsed as an enabled link");
        const RECT bounds = Bounds(link, dialog);
        const RECT ip = Bounds(GetDlgItem(dialog, 164), dialog);
        Ui::Metrics metrics;
        metrics.dpi = GetDpiForWindow(dialog);
        const RECT column = Bounds(GetDlgItem(dialog, 157), dialog);
        Check(bounds.left == column.left,
              "address import link is not aligned with the second-column radio buttons");
        Check(std::abs(bounds.top + bounds.bottom - ip.top - ip.bottom) <= 1,
              "address import link is not vertically centered on the IPv4 input");
        HDC dc = GetDC(link);
        Check(dc != nullptr, "cannot inspect address import link background");
        if (dc) {
            const auto background = reinterpret_cast<HBRUSH>(SendMessageW(dialog, WM_CTLCOLORSTATIC,
                reinterpret_cast<WPARAM>(dc), reinterpret_cast<LPARAM>(link)));
            LOGBRUSH brush{};
            const COLORREF page = Ui::DialogPalette().page;
            Check(GetObjectW(background, sizeof(brush), &brush) == sizeof(brush) &&
                  brush.lbStyle == BS_SOLID && brush.lbColor == page && GetBkColor(dc) == page,
                  "address import link background differs from the dialog");
            ReleaseDC(link, dc);
        }
        SIZE ideal{};
        SendMessageW(link, LM_GETIDEALSIZE, bounds.right - bounds.left,
                     reinterpret_cast<LPARAM>(&ideal));
        Check(ideal.cy <= bounds.bottom - bounds.top,
              "translated address import link is clipped");
        for (int mode : {160, 161, 162, 163, 156, 157, 158, 159}) {
            SendMessageW(GetDlgItem(dialog, mode), BM_CLICK, 0, 0);
            Check((IsWindowVisible(link) != FALSE) == (mode == 160),
                  "address import link is visible outside IPv4 mode or hidden in IPv4 mode");
            for (int id : {164, 165, 166, 167, 168, 174}) {
                const HWND control = GetDlgItem(dialog, id);
                if (IsWindowVisible(control)) {
                    const RECT input = Bounds(control, dialog);
                    if (IsWindowVisible(link))
                        Check(!Overlap(bounds, input),
                              "address import link overlaps an address input");
                    if (id == 166) {
                        Check(input.right - input.left >= metrics.Sc(104),
                              "subnet mask input became too narrow for four octets");
                    }
                }
            }
        }
        SendMessageW(GetDlgItem(dialog, 160), BM_CLICK, 0, 0);
        Check(IsWindowVisible(link) != FALSE,
              "address import link did not reappear when returning to IPv4 mode");
        InspectPaint(link);
    }
    static BOOL CALLBACK FindPicker(HWND window, LPARAM data) {
        auto& result = *reinterpret_cast<HWND*>(data);
        wchar_t name[32]{};
        GetClassNameW(window, name, static_cast<int>(std::size(name)));
        if (IsWindowVisible(window) && wcscmp(name, L"#32770") == 0) {
            result = window;
            return FALSE;
        }
        return TRUE;
    }
    void SetPickerName(const std::wstring& value) const {
        SendMessageW(picker, CDM_SETCONTROLTEXT, edt1, reinterpret_cast<LPARAM>(value.c_str()));
        HWND name = GetDlgItem(picker, cmb13);
        if (name) {
            wchar_t type[64]{};
            GetClassNameW(name, type, static_cast<int>(std::size(type)));
            if (wcscmp(type, WC_COMBOBOXEXW) == 0) {
                if (HWND edit = reinterpret_cast<HWND>(SendMessageW(name, CBEM_GETEDITCONTROL, 0, 0)))
                    name = edit;
            }
            SetWindowTextW(name, value.c_str());
        }
        if (HWND edit = GetDlgItem(picker, edt1)) SetWindowTextW(edit, value.c_str());
    }
    std::wstring PickerName() const {
        HWND name = GetDlgItem(picker, cmb13);
        if (!name) name = GetDlgItem(picker, edt1);
        wchar_t value[32768]{};
        GetWindowTextW(name, value, static_cast<int>(std::size(value)));
        return value;
    }
    static BOOL CALLBACK DescribeControl(HWND window, LPARAM) {
        wchar_t type[64]{}, text[512]{};
        GetClassNameW(window, type, static_cast<int>(std::size(type)));
        GetWindowTextW(window, text, static_cast<int>(std::size(text)));
        if (wcscmp(type, L"Edit") == 0 || wcscmp(type, L"ComboBox") == 0 ||
            wcscmp(type, WC_COMBOBOXEXW) == 0 || wcscmp(type, L"Button") == 0)
            std::cerr << "picker control " << GetDlgCtrlID(window) << ' ' << WideToUtf8(type)
                      << " text=" << WideToUtf8(text) << '\n';
        return TRUE;
    }
    static void CALLBACK Tick(HWND, UINT, UINT_PTR timer, DWORD) {
        if (!active) return;
        auto& p = *active;
        if (GetTickCount64() - p.started > 12000) {
            p.Check(false, "address file picker automation timed out");
            if (p.picker) {
                std::cerr << "expected import file: " << WideToUtf8(p.path)
                          << "\nactual picker name: " << WideToUtf8(p.PickerName()) << '\n';
            }
            HWND popup = nullptr;
            EnumThreadWindows(GetCurrentThreadId(), FindPicker, reinterpret_cast<LPARAM>(&popup));
            if (popup) {
                std::cerr << "import picker timeout at stage " << p.stage << '\n';
                EnumChildWindows(popup, DescribeControl, 0);
                PostMessageW(popup, WM_COMMAND, IDCANCEL, 0);
            }
            if (p.dialog && IsWindowEnabled(p.dialog)) {
                KillTimer(nullptr, timer);
                PostMessageW(p.dialog, WM_COMMAND, IDCANCEL, 0);
            }
            return;
        }
        if (p.stage == 0) {
            p.dialog = Ui::ModalWindow();
            if (!p.dialog || !GetDlgItem(p.dialog, 175)) return;
            p.Inspect();
            if (!p.load) {
                KillTimer(nullptr, timer);
                p.done = true;
                PostMessageW(p.dialog, WM_COMMAND, IDCANCEL, 0);
                return;
            }
            p.Check(ListView_GetItemCount(GetDlgItem(p.dialog, 169)) == 2,
                    "old address duplicates were not removed when opening the editor");
            p.stage = 1;
            const HWND link = GetDlgItem(p.dialog, 175);
            SetFocus(link);
            p.InspectPaint(link);
            if (p.cancelPicker) {
                SendMessageW(link, WM_KEYDOWN, VK_RETURN, 0);
                SendMessageW(link, WM_KEYUP, VK_RETURN, 0);
            } else {
                RECT client{};
                GetClientRect(link, &client);
                LHITTESTINFO hit{};
                hit.pt.y = client.bottom / 2;
                bool found = false;
                for (hit.pt.x = 0; hit.pt.x < client.right; ++hit.pt.x) {
                    if (SendMessageW(link, LM_HITTEST, 0, reinterpret_cast<LPARAM>(&hit))) {
                        found = true;
                        break;
                    }
                }
                p.Check(found, "address import link has no clickable text");
                if (found) {
                    const LPARAM point = MAKELPARAM(hit.pt.x, hit.pt.y);
                    SendMessageW(link, WM_LBUTTONDOWN, MK_LBUTTON, point);
                    p.InspectPaint(link);
                    SendMessageW(link, WM_LBUTTONUP, 0, point);
                }
            }
            return;
        }
        if (p.stage == 1) {
            EnumThreadWindows(GetCurrentThreadId(), FindPicker, reinterpret_cast<LPARAM>(&p.picker));
            if (!p.picker) return;
            p.InspectPaint(GetDlgItem(p.dialog, 175));
            if (p.cancelPicker) {
                p.stage = 4;
                PostMessageW(p.picker, WM_COMMAND, IDCANCEL, 0);
            } else {
                // Shell может ещё восстанавливать прежнюю папку после создания окна.
                // Сначала явно переходим в каталог, а имя задаём после завершения перехода.
                p.stage = 2;
                p.SetPickerName(std::filesystem::path(p.path).parent_path().wstring() + L"\\");
                PostMessageW(p.picker, WM_COMMAND, IDOK, 0);
            }
            return;
        }
        if (p.stage == 2) {
            // После перехода в каталог диалог очищает поле имени файла.
            // CDM_GETFOLDERPATH в современном варианте окна не возвращает путь.
            if (!p.PickerName().empty()) return;
            p.SetPickerName(std::filesystem::path(p.path).filename().wstring());
            p.stage = 3;
            return;
        }
        if (p.stage == 3) {
            if (p.PickerName() != std::filesystem::path(p.path).filename().wstring()) return;
            p.stage = 4;
            PostMessageW(p.picker, WM_COMMAND, IDOK, 0);
            return;
        }
        if (p.stage == 4 && IsWindowEnabled(p.dialog)) {
            p.InspectPaint(GetDlgItem(p.dialog, 175));
            p.Check(ListView_GetItemCount(GetDlgItem(p.dialog, 169)) == (p.cancelPicker ? 2 : 5),
                    "file import did not aggregate the address list");
            if (!p.cancelPicker) {
                wchar_t text[128]{};
                ListView_GetItemText(GetDlgItem(p.dialog, 169), 3, 0, text, static_cast<int>(std::size(text)));
                p.Check(std::wstring_view(text) == L"192.168.37.192/26",
                        "overlapping imported ranges are not displayed as one /26 subnet");
            }
            KillTimer(nullptr, timer);
            p.done = true;
            if (!p.cancelPicker && !p.cancelEditor && CurrentUiLang() == UiLang::Russian) {
                std::filesystem::create_directories(L"build-tests/ui-import");
                p.Check(SaveWindow(p.dialog, L"build-tests/ui-import/address-import.bmp"),
                        "could not save address import preview");
            }
            PostMessageW(p.dialog, WM_COMMAND, p.cancelEditor ? IDCANCEL : IDOK, 0);
        }
    }
};

void AddressImportEditors() {
    const auto original = CurrentUiLang();
    size_t count = 0;
    const auto* languages = UiLangs(count);
    for (size_t i = 0; i < count; ++i) {
        SetUiLang(languages[i].lang);
        for (UINT id : {IDS_RDA_IMPORT_FILE, IDS_RDA_IMPORT_TITLE, IDS_RDA_IMPORT_FILTER,
                        IDS_RDA_IMPORT_ERROR, IDS_RDA_IMPORT_EMPTY}) {
            const HRSRC resource = FindResourceExW(GetModuleHandleW(nullptr), RT_STRING,
                MAKEINTRESOURCEW((id >> 4) + 1), languages[i].winLangId);
            Require(resource != nullptr, "address import translation block is missing");
            const auto* value = static_cast<const WORD*>(LockResource(
                LoadResource(GetModuleHandleW(nullptr), resource)));
            for (UINT slot = 0; slot < (id & 15); ++slot) value += *value + 1;
            Require(*value != 0, "address import string is missing in a supported language");
        }
        AddressImportProbe probe;
        AddressImportProbe::active = &probe;
        std::vector<AddrItem> items;
        const auto timer = SetTimer(nullptr, 0, 15, AddressImportProbe::Tick);
        Require(timer != 0, "cannot start import link layout probe");
        RuleDialogs::ChooseAddresses(nullptr, GetModuleHandleW(nullptr), nullptr, items);
        KillTimer(nullptr, timer);
        AddressImportProbe::active = nullptr;
        Require(probe.done && probe.error.empty(), probe.error.empty()
            ? "import link layout probe did not run" : probe.error.c_str());
    }
    const auto file = std::filesystem::temp_directory_path() /
        (L"FirewallX-addresses-" + std::to_wstring(GetCurrentProcessId()) + L"-тест.txt");
    {
        std::ofstream stream(file, std::ios::binary);
        stream << "192.168.37.215\n192.168.37.215/27\n192.168.37.215/255.255.255.224\n"
               << "192.168.37.192 - 192.168.37.223\n192.168.37.223 - 192.168.37.255\n"
               << "081.122.089.112 - 081.122.089.119 , 000 ,\n"
               << "[2001:db8::1]\n2001:0DB8:0000:0000:0000:0000:0000:0001/128\n2001:db8::1/64";
        Require(stream.good(), "cannot create address import UI fixture");
    }
    for (UiLang language : {UiLang::Russian, UiLang::English, UiLang::Arabic})
    for (int scenario : {0, 1, 2}) {
        SetUiLang(language);
        AddrItem host, other;
        Require(ParseIpAddr(L"192.168.37.215", host.addr) && ParseIpAddr(L"10.0.0.1", other.addr),
                "invalid address import UI fixture");
        AddrItem duplicate = host;
        duplicate.prefix = 32;
        std::vector<AddrItem> items{host, duplicate, other};
        const auto before = items;
        AddressImportProbe probe;
        probe.load = true;
        probe.cancelPicker = scenario == 1;
        probe.cancelEditor = scenario == 2;
        probe.path = file.wstring();
        AddressImportProbe::active = &probe;
        const auto timer = SetTimer(nullptr, 0, 15, AddressImportProbe::Tick);
        Require(timer != 0, "cannot start address import file picker probe");
        const bool accepted = RuleDialogs::ChooseAddresses(nullptr, GetModuleHandleW(nullptr), nullptr, items);
        KillTimer(nullptr, timer);
        AddressImportProbe::active = nullptr;
        Require(probe.done && probe.error.empty(), probe.error.empty()
            ? "address import file picker probe did not run" : probe.error.c_str());
        Require(accepted != probe.cancelEditor, "address import editor return value is wrong");
        Require(items.size() == (probe.cancelEditor ? 3u : probe.cancelPicker ? 2u : 5u),
                "address file import result is wrong");
        if (probe.cancelEditor) Require(items == before, "cancelled import changed the caller's addresses");
        else {
            Require(items[0] == host && items[1] == other, "import reordered existing addresses");
            if (!probe.cancelPicker) {
                AddrItem network;
                Require(ParseIpAddr(L"192.168.37.192", network.addr), "invalid aggregated subnet fixture");
                network.prefix = 26;
                Require(items[3] == network, "file import did not retain the aggregated /26 subnet");
            }
        }
    }
    std::filesystem::remove(file);
    SetUiLang(original);
}

} // namespace
