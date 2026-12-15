#include "TemplateEditor.h"
#include "AppRulesEditor.h"
#include "StringRes.h"
#include "UiKit.h"
#include <algorithm>
#include <commctrl.h>
#include <objbase.h>

namespace {
using RulePresets::TemplateDocument;

std::wstring Strip(std::wstring_view text) {
    const size_t first = text.find_first_not_of(L" \t\r\n");
    if (first == std::wstring_view::npos) return {};
    return std::wstring(text.substr(first, text.find_last_not_of(L" \t\r\n") - first + 1));
}

std::vector<std::wstring> Parts(std::wstring_view text, wchar_t separator = L'|') {
    std::vector<std::wstring> result;
    do {
        const size_t end = text.find(separator);
        result.emplace_back(text.substr(0, end));
        if (end == std::wstring_view::npos) break;
        text.remove_prefix(end + 1);
    } while (true);
    return result;
}

std::wstring Value(const RulePresets::TemplateFields& fields, const wchar_t* key) {
    const auto found = fields.find(key);
    return found == fields.end() ? std::wstring() : found->second;
}

std::wstring NewStringKey(const TemplateDocument& document, std::wstring key) {
    const auto used = [&] {
        for (const wchar_t* field : {L"id", L"nameformat", L"servicenameformat", L"servicetitleformat"})
            if (EqualNoCase(Value(document.settings, field), key)) return true;
        for (const auto& [language, strings] : document.translations)
            if (strings.contains(key)) return true;
        return std::any_of(document.rules.begin(), document.rules.end(), [&](const auto& item) {
            return item.nameKey == key;
        });
    };
    while (used()) key += L'_';
    return key;
}

void Error(HWND owner, DWORD error, const std::wstring& path = {}) {
    const auto text = LoadStringResFmt(IDS_TEMPLATE_ERROR_FMT, path.c_str(), error,
        FormatWinError(error).c_str());
    Ui::ShowMessage(owner, text.c_str(), LoadStringRes(IDS_TEMPLATE_MANAGER).c_str(), MB_ICONERROR);
}

std::wstring NewFilename() {
    GUID guid{};
    if (FAILED(CoCreateGuid(&guid))) return {};
    wchar_t text[40]{};
    StringFromGUID2(guid, text, static_cast<int>(std::size(text)));
    std::wstring name(text + 1);
    name.pop_back();
    return L"custom-" + name + L".ini";
}

void ComboStrings(HWND combo, const std::vector<std::wstring>& values, size_t selected = 0) {
    for (const auto& value : values) SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(value.c_str()));
    SendMessageW(combo, CB_SETCURSEL, selected, 0);
}

void Columns(HWND list, int width, UINT first, UINT second) {
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT | LVCF_WIDTH;
    std::wstring title = LoadStringRes(first);
    column.pszText = title.data();
    column.cx = width / 3;
    ListView_InsertColumn(list, 0, &column);
    title = LoadStringRes(second);
    column.pszText = title.data();
    column.cx = width - column.cx - 24;
    ListView_InsertColumn(list, 1, &column);
    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
}

void Row(HWND list, int row, const std::wstring& label, const std::wstring& value) {
    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.iItem = row;
    item.pszText = const_cast<wchar_t*>(label.c_str());
    ListView_InsertItem(list, &item);
    ListView_SetItemText(list, row, 1, const_cast<wchar_t*>(value.c_str()));
}

class TextEditor : public Ui::Modal {
public:
    std::wstring caption, value;
    bool paths = false;
protected:
    bool ModernStyle() const override { return true; }
    bool StyledFooter() const override { return true; }
    int InitialFocusId() const override { return 600; }
    void OnInit() override {
        const auto& m = M();
        SetHeader(caption, LoadStringRes(paths ? IDS_TEMPLATE_PATH_NOTE : IDS_TEMPLATE_TRANSLATIONS_NOTE));
        std::wstring text = value;
        if (paths) {
            text.clear();
            for (const auto& path : Parts(value, L';')) {
                if (!text.empty()) text += L"\r\n";
                text += path;
            }
        }
        const int y = headerH() + m.margin();
        HWND edit = Edit(text, m.margin(), y, clientW() - 2 * m.margin(),
            paths ? m.Sc(160) : m.editH(), 600, paths ? ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL | ES_WANTRETURN : 0);
        SendMessageW(edit, EM_SETLIMITTEXT, 65535, 0);
        if (paths) Ui::KeepLeftToRight(edit);
        FitFooter(y + (paths ? m.Sc(160) : m.editH()) + m.section());
        OkCancel();
    }
    bool OnOk() override {
        value = Strip(Text(600));
        if (paths) {
            std::wstring list;
            for (const auto& line : Parts(value, L'\n')) {
                const auto path = Strip(line);
                if (path.empty()) continue;
                if (!list.empty()) list += L';';
                list += path;
            }
            value = std::move(list);
        }
        return true;
    }
};

constexpr const wchar_t* searchKeys[] = {L"programfiles", L"commonprogramfiles", L"localappdata",
    L"roamingappdata", L"programdata", L"windows", L"userprofile", L"public", L"desktop",
    L"documents", L"downloads", L"driveroot"};

class DiscoveryEditor : public Ui::Modal {
public:
    RulePresets::TemplateFields fields;
protected:
    enum { List = 620, EditPaths, System, Fixed, Letters };
    bool ModernStyle() const override { return true; }
    bool StyledFooter() const override { return true; }
    void OnInit() override {
        const auto& m = M();
        SetHeader(LoadStringRes(IDS_TEMPLATE_DISCOVERY), LoadStringRes(IDS_TEMPLATE_DISCOVERY_NOTE));
        const int x = m.margin(), w = clientW() - 2 * x;
        int y = headerH() + m.margin();
        Check(LoadStringRes(IDS_TEMPLATE_SYSTEM_DRIVE), x, y, w, m.checkH(), System);
        y += m.checkH() + m.gapS();
        Check(LoadStringRes(IDS_TEMPLATE_FIXED_DRIVES), x, y, w, m.checkH(), Fixed);
        y += m.checkH() + m.gap();
        Label(LoadStringRes(IDS_TEMPLATE_DRIVE_LETTERS), x, y, w, m.labelH());
        y += m.labelH() + m.gapS();
        std::wstring letters;
        const auto drives = Parts(Value(fields, L"drives"), L';');
        for (const auto& raw : drives) {
            const auto drive = Strip(raw);
            if (EqualNoCase(drive, L"system") || drive.empty()) SetChecked(System, true);
            else if (EqualNoCase(drive, L"fixed")) SetChecked(Fixed, true);
            else { if (!letters.empty()) letters += L";"; letters += drive; }
        }
        LtrEdit(letters.c_str(), x, y, w, m.editH(), Letters);
        y += m.editH() + m.section();
        names_ = Parts(LoadStringRes(IDS_TEMPLATE_ROOTS));
        ListView(x, y, w, m.Sc(270), List, LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS);
        Columns(Item(List), w, IDS_TEMPLATE_FOLDER, IDS_TEMPLATE_PATHS);
        for (size_t i = 0; i < std::size(searchKeys); ++i)
            Row(Item(List), static_cast<int>(i), names_[i], Value(fields, searchKeys[i]));
        y += m.Sc(270) + m.gap();
        Button(LoadStringRes(IDS_BTN_EDIT), x, y, m.btnW(), m.btnH(), EditPaths);
        FitFooter(y + m.btnH() + m.section());
        OkCancel();
    }
    bool OnCommand(int id, int) override {
        if (id != EditPaths) return false;
        const int row = ListView_GetNextItem(Item(List), -1, LVNI_SELECTED);
        if (row < 0 || static_cast<size_t>(row) >= std::size(searchKeys)) return true;
        TextEditor dialog;
        dialog.caption = names_[static_cast<size_t>(row)];
        dialog.value = Value(fields, searchKeys[row]);
        dialog.paths = true;
        if (dialog.Run(hwnd(), inst(), LoadStringRes(IDS_TEMPLATE_PATHS), 590, 290)) {
            if (dialog.value.empty()) fields.erase(searchKeys[row]);
            else fields[searchKeys[row]] = dialog.value;
            ListView_SetItemText(Item(List), row, 1, dialog.value.data());
        }
        return true;
    }
    bool OnNotify(LPNMHDR header, LRESULT& result) override {
        if (header->idFrom == List && header->code == NM_DBLCLK) {
            OnCommand(EditPaths, 0); result = 0; return true;
        }
        return false;
    }
    bool OnOk() override {
        std::wstring drives;
        if (Checked(System)) drives = L"system";
        if (Checked(Fixed)) { if (!drives.empty()) drives += L';'; drives += L"fixed"; }
        std::wstring letters = Strip(Text(Letters));
        for (wchar_t& c : letters) if (c == L',' || c == L' ' || c == L'\t') c = L';';
        for (const auto& raw : Parts(letters, L';')) {
            if (raw.empty()) continue;
            const auto drive = Strip(raw);
            const wchar_t c = drive.front() >= L'a' && drive.front() <= L'z' ? drive.front() - L'a' + L'A' : drive.front();
            if (c < L'A' || c > L'Z' || (drive.size() != 1 && (drive.size() != 2 || drive[1] != L':'))) {
                Ui::ShowMessage(hwnd(), LoadStringRes(IDS_TEMPLATE_DRIVE_LETTERS).c_str(),
                    LoadStringRes(IDS_TEMPLATE_DISCOVERY).c_str(), MB_ICONWARNING);
                SetFocus(Item(Letters)); return false;
            }
            if (!drives.empty()) drives += L';';
            drives += c; drives += L':';
        }
        if (drives.empty()) { SetFocus(Item(System)); return false; }
        fields[L"drives"] = std::move(drives);
        return true;
    }
private:
    std::vector<std::wstring> names_;
};

constexpr const wchar_t* hostKeys[] = {L"app", L"service", L"app_service", L"system_service_group",
    L"service_fallback", L"kernel", L"postapp_pid_zero"};
constexpr const wchar_t* advancedKeys[] = {L"order", L"services", L"excludefromgeneration",
    L"nameformat", L"servicenameformat", L"servicetitleformat"};

class AdvancedEditor : public Ui::Modal {
public:
    RulePresets::TemplateFields fields;
    bool hasServiceBindings = false;
protected:
    bool ModernStyle() const override { return true; }
    bool StyledFooter() const override { return true; }
    void OnInit() override {
        const auto& m = M();
        SetHeader(LoadStringRes(IDS_TEMPLATE_ADVANCED), LoadStringRes(IDS_TEMPLATE_ADVANCED_NOTE));
        const int x = m.margin(), w = clientW() - 2 * x;
        int y = headerH() + m.margin();
        auto labels = Parts(LoadStringRes(IDS_TEMPLATE_ADVANCED_FIELDS));
        Label(labels[0], x, y, w, m.labelH()); y += m.labelH() + m.gapS();
        Combo(x, y, w, m.editH() * 9, 640);
        size_t selected = 0;
        for (size_t i = 0; i < std::size(hostKeys); ++i) if (Value(fields, L"host") == hostKeys[i]) selected = i;
        ComboStrings(Item(640), Parts(LoadStringRes(IDS_TEMPLATE_HOSTS)), selected);
        y += m.editH() + m.gap();
        for (size_t i = 0; i < std::size(advancedKeys); ++i) {
            Label(labels[i + 1], x, y, w, m.labelH()); y += m.labelH() + m.gapS();
            LtrEdit(Value(fields, advancedKeys[i]).c_str(), x, y, w, m.editH(), 641 + static_cast<int>(i));
            y += m.editH() + m.gap();
        }
        Check(LoadStringRes(IDS_TEMPLATE_REQUIRE_DLL), x, y, w, m.checkH(), 648);
        SetChecked(648, Value(fields, L"requireservicedll") == L"1"); y += m.checkH() + m.gap();
        Check(LoadStringRes(IDS_TEMPLATE_AUTO_UNSIGNED), x, y, w, 2 * m.checkH(), 649);
        SetChecked(649, Value(fields, L"autowithoutsignature") == L"1");
        FitFooter(y + 2 * m.checkH() + m.section());
        OkCancel();
    }
    bool OnOk() override {
        const LRESULT selected = SendMessageW(Item(640), CB_GETCURSEL, 0, 0);
        if (selected < 0 || static_cast<size_t>(selected) >= std::size(hostKeys)) return false;
        const std::wstring_view host = hostKeys[selected];
        // Нельзя молча превращать привязку к службе в условие «любой сервис».
        if (hasServiceBindings && host != L"service" && host != L"app_service" && host != L"system_service_group") {
            Ui::ShowMessage(hwnd(), LoadStringRes(IDS_TEMPLATE_UNBIND_SERVICES).c_str(),
                LoadStringRes(IDS_TEMPLATE_ADVANCED).c_str(), MB_ICONWARNING);
            SetFocus(Item(640));
            return false;
        }
        fields[L"host"] = host;
        for (size_t i = 0; i < std::size(advancedKeys); ++i) {
            auto value = Strip(Text(641 + static_cast<int>(i)));
            if (value.empty()) fields.erase(advancedKeys[i]);
            else fields[advancedKeys[i]] = std::move(value);
        }
        fields[L"requireservicedll"] = Checked(648) ? L"1" : L"0";
        fields[L"autowithoutsignature"] = Checked(649) ? L"1" : L"0";
        return true;
    }
};

class TranslationsEditor : public Ui::Modal {
public:
    TemplateDocument document;
protected:
    bool ModernStyle() const override { return true; }
    bool StyledFooter() const override { return true; }
    void OnInit() override {
        const auto& m = M();
        SetHeader(LoadStringRes(IDS_TEMPLATE_TRANSLATIONS), LoadStringRes(IDS_TEMPLATE_TRANSLATIONS_NOTE));
        const int x = m.margin(), w = clientW() - 2 * x;
        int y = headerH() + m.margin();
        Combo(x, y, w, m.editH() * 12, 660);
        size_t count = 0; const UiLangInfo* languages = UiLangs(count);
        std::vector<std::wstring> names;
        size_t selected = 0;
        for (size_t i = 0; i < count; ++i) {
            ids_.push_back(languages[i].winLangId); names.emplace_back(languages[i].nativeName);
            if (languages[i].winLangId == RulePresets::TemplateLanguage()) selected = i;
        }
        for (const auto& [id, strings] : document.translations) {
            if (std::find(ids_.begin(), ids_.end(), id) != ids_.end()) continue;
            wchar_t code[8]{}; swprintf_s(code, L"%04X", id);
            ids_.push_back(id); names.emplace_back(code);
        }
        ComboStrings(Item(660), names, selected);
        y += m.editH() + m.gap();
        ListView(x, y, w, m.Sc(280), 661, LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS);
        Columns(Item(661), w, IDS_TEMPLATE_KEY, IDS_TEMPLATE_VALUE);
        y += m.Sc(280) + m.gap();
        Button(LoadStringRes(IDS_BTN_EDIT), x, y, m.btnW(), m.btnH(), 662);
        FitFooter(y + m.btnH() + m.section());
        Fill(); OkCancel();
    }
    bool OnCommand(int id, int code) override {
        if (id == 660 && code == CBN_SELCHANGE) { Fill(); return true; }
        if (id != 662) return false;
        const int row = ListView_GetNextItem(Item(661), -1, LVNI_SELECTED);
        if (row < 0 || static_cast<size_t>(row) >= keys_.size()) return true;
        TextEditor dialog;
        dialog.caption = keys_[static_cast<size_t>(row)];
        dialog.value = Value(document.translations[Language()], dialog.caption.c_str());
        if (dialog.Run(hwnd(), inst(), LoadStringRes(IDS_TEMPLATE_TRANSLATIONS), 620, 190)) {
            document.translations[Language()][dialog.caption] = dialog.value;
            ListView_SetItemText(Item(661), row, 1, dialog.value.data());
        }
        return true;
    }
    bool OnNotify(LPNMHDR header, LRESULT& result) override {
        if (header->idFrom == 661 && header->code == NM_DBLCLK) {
            OnCommand(662, 0); result = 0; return true;
        }
        return false;
    }
private:
    std::vector<WORD> ids_;
    std::vector<std::wstring> keys_;
    WORD Language() const {
        const LRESULT selected = SendMessageW(Item(660), CB_GETCURSEL, 0, 0);
        return selected >= 0 && static_cast<size_t>(selected) < ids_.size() ? ids_[static_cast<size_t>(selected)] : 0x0409;
    }
    void Fill() {
        keys_.clear();
        for (const auto& [id, strings] : document.translations)
            for (const auto& [key, value] : strings) keys_.push_back(key);
        for (const wchar_t* key : {L"id", L"nameformat", L"servicenameformat", L"servicetitleformat"}) {
            const auto value = Value(document.settings, key);
            if (!value.empty()) keys_.push_back(value);
        }
        std::sort(keys_.begin(), keys_.end());
        keys_.erase(std::unique(keys_.begin(), keys_.end()), keys_.end());
        ListView_DeleteAllItems(Item(661));
        const auto found = document.translations.find(Language());
        for (size_t i = 0; i < keys_.size(); ++i)
            Row(Item(661), static_cast<int>(i), keys_[i], found == document.translations.end()
                ? std::wstring() : Value(found->second, keys_[i].c_str()));
    }
};

class DocumentEditor : public Ui::Modal {
public:
    TemplateDocument document;
    std::wstring filename;
protected:
    enum { Title = 680, Executables, File, Generate, Rules, Discovery, Translations, Advanced, Summary };
    bool ModernStyle() const override { return true; }
    bool StyledFooter() const override { return true; }
    int InitialFocusId() const override { return Title; }
    void OnInit() override {
        const auto& m = M();
        SetHeader(LoadStringRes(IDS_TEMPLATE_MANAGER), LoadStringRes(IDS_TEMPLATE_EDITOR_NOTE));
        const int x = m.margin(), w = clientW() - 2 * x;
        int y = headerH() + m.margin();
        const auto labels = Parts(LoadStringRes(IDS_TEMPLATE_FIELDS));
        const std::wstring values[] = {RulePresets::TemplateText(document, Value(document.settings, L"id")),
            Value(document.settings, L"executables"), filename};
        for (int i = 0; i < 3; ++i) {
            Label(labels[static_cast<size_t>(i)], x, y, w, m.labelH()); y += m.labelH() + m.gapS();
            HWND edit = Edit(values[i], x, y, w, m.editH(), Title + i);
            if (i) Ui::KeepLeftToRight(edit);
            SendMessageW(edit, EM_SETLIMITTEXT, i == 2 ? 180 : 65535, 0);
            if (i == 2 && !document.sourcePath.empty()) SendMessageW(edit, EM_SETREADONLY, TRUE, 0);
            y += m.editH() + m.section();
        }
        Check(labels[3], x, y, w, m.checkH(), Generate);
        SetChecked(Generate, Value(document.settings, L"generate") != L"0");
        y += m.checkH() + m.section();
        const UINT captions[] = {IDS_TEMPLATE_RULES, IDS_TEMPLATE_DISCOVERY, IDS_TEMPLATE_TRANSLATIONS, IDS_TEMPLATE_ADVANCED};
        for (int i = 0; i < 4; ++i) {
            Button(LoadStringRes(captions[i]), x, y, w, m.btnH(), Rules + i);
            y += m.btnH() + m.gap();
        }
        Note(L"", x, y, w, m.labelH(), Summary);
        FitFooter(y + m.labelH() + m.section());
        RefreshSummary();
        OkCancel(LoadStringRes(IDS_TEMPLATE_SAVE));
        loading_ = false;
    }
    bool OnCommand(int id, int code) override {
        if (loading_) return false;
        if (code == EN_CHANGE || (id == Generate && code == BN_CLICKED)) { dirty_ = true; return true; }
        if (id < Rules || id > Advanced) return false;
        Pull();
        if (id == Rules) dirty_ |= AppRulesEditor::EditTemplate(hwnd(), inst(), document);
        if (id == Discovery) {
            DiscoveryEditor dialog; dialog.fields = document.discovery;
            if (dialog.Run(hwnd(), inst(), LoadStringRes(IDS_TEMPLATE_DISCOVERY), 680, 580)) {
                document.discovery = std::move(dialog.fields); dirty_ = true;
            }
        }
        if (id == Translations) {
            PrepareNames();
            TranslationsEditor dialog; dialog.document = document;
            if (dialog.Run(hwnd(), inst(), LoadStringRes(IDS_TEMPLATE_TRANSLATIONS), 680, 450)) {
                document.translations = std::move(dialog.document.translations);
                for (auto& item : document.rules) {
                    if (item.rule.autoName) continue;
                    item.rule.name = RulePresets::TemplateText(document, item.nameKey);
                    item.originalName = item.rule.name;
                }
                loading_ = true;
                SetText(Title, RulePresets::TemplateText(document, Value(document.settings, L"id")));
                loading_ = false; dirty_ = true;
            }
        }
        if (id == Advanced) {
            AdvancedEditor dialog; dialog.fields = document.settings;
            dialog.hasServiceBindings = std::any_of(document.rules.begin(), document.rules.end(),
                [](const auto& item) { return item.bindServices; });
            if (dialog.Run(hwnd(), inst(), LoadStringRes(IDS_TEMPLATE_ADVANCED), 660, 610)) {
                document.settings = std::move(dialog.fields);
                const bool postapp = Value(document.settings, L"host") == L"postapp_pid_zero";
                for (auto& item : document.rules) {
                    item.rule.scope = postapp ? RuleScope::PostApp : RuleScope::App;
                    if (postapp) item.rule.conds |= CondPidZero;
                    else item.rule.conds &= ~CondPidZero;
                }
                dirty_ = true;
            }
        }
        RefreshSummary();
        return true;
    }
    bool OnOk() override {
        Pull(); PrepareNames();
        filename = Strip(Text(File));
        if (Strip(Text(Title)).empty() || filename.size() < 5 ||
            filename.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos || filename.front() == L'.' ||
            !EqualNoCase(filename.substr(filename.size() - 4), L".ini")) {
            Invalid(); return false;
        }
        std::wstring path = document.sourcePath;
        if (path.empty()) {
            const std::wstring folder = RulePresets::UserTemplateDirectory();
            if (!CreateDirectoryW(folder.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
                Error(hwnd(), GetLastError(), folder); return false;
            }
            path = folder + L"\\" + filename;
        }
        std::wstring errorFile;
        const DWORD error = RulePresets::SaveTemplate(path, document, &errorFile);
        if (error != ERROR_SUCCESS) {
            if (error == ERROR_BAD_FORMAT) Invalid(errorFile);
            else if (error == ERROR_REVISION_MISMATCH)
                Ui::ShowMessage(hwnd(), LoadStringRes(IDS_TEMPLATE_CONFLICT).c_str(),
                    LoadStringRes(IDS_TEMPLATE_MANAGER).c_str(), MB_ICONWARNING);
            else Error(hwnd(), error, errorFile);
            return false;
        }
        return true;
    }
    bool OnCancel() override {
        return !dirty_ || Ui::ShowMessage(hwnd(), LoadStringRes(IDS_TEMPLATE_DISCARD).c_str(),
            LoadStringRes(IDS_TEMPLATE_MANAGER).c_str(), MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2) == IDYES;
    }
private:
    bool loading_ = true, dirty_ = false;
    void Invalid(const std::wstring& path = {}) {
        std::wstring text = LoadStringRes(IDS_TEMPLATE_INVALID);
        if (!path.empty()) text += L"\r\n\r\n" + path;
        Ui::ShowMessage(hwnd(), text.c_str(),
            LoadStringRes(IDS_TEMPLATE_MANAGER).c_str(), MB_ICONWARNING);
    }
    void Pull() {
        const std::wstring key = Value(document.settings, L"id"), title = Strip(Text(Title));
        if (title != RulePresets::TemplateText(document, key))
            document.translations[RulePresets::TemplateLanguage()][key] = title;
        document.settings[L"executables"] = Strip(Text(Executables));
        document.settings[L"generate"] = Checked(Generate) ? L"1" : L"0";
    }
    void RefreshSummary() {
        SetText(Summary, LoadStringResFmt(IDS_TEMPLATE_SUMMARY, static_cast<unsigned>(document.rules.size()),
            static_cast<unsigned>(document.translations.size())));
    }
    void PrepareNames() {
        for (size_t i = 0; i < document.rules.size(); ++i) {
            auto& item = document.rules[i];
            if (item.rule.autoName || (!item.nameKey.empty() && item.rule.name == item.originalName)) continue;
            const std::wstring old = item.nameKey;
            std::wstring key = NewStringKey(document, L"editor_rule_" + std::to_wstring(i + 1));
            for (auto& [language, strings] : document.translations) {
                const auto original = strings.find(old);
                if (original != strings.end()) strings[key] = original->second;
            }
            document.translations[RulePresets::TemplateLanguage()][key] = item.rule.name;
            item.nameKey = std::move(key); item.originalName = item.rule.name;
        }
        // Ручные подписи без формата используются дословно. Для службы нужен
        // только обязательный формат заголовка предложения, а не имени правила.
        const std::wstring host = Value(document.settings, L"host");
        if ((host == L"service" || host == L"app_service") &&
            Value(document.settings, L"servicetitleformat").empty()) {
            const auto key = NewStringKey(document, L"editor_servicetitleformat");
            document.settings[L"servicetitleformat"] = key;
            document.translations[RulePresets::TemplateLanguage()][key] = LoadStringRes(IDS_TEMPLATE_RULE_FORMAT);
        }
    }
};

TemplateDocument BlankDocument() {
    TemplateDocument document;
    document.settings = {{L"id", L"application"}, {L"host", L"app"}, {L"executables", L""}, {L"generate", L"1"}};
    document.translations[RulePresets::TemplateLanguage()][L"application"] = LoadStringRes(IDS_TEMPLATE_NEW_TITLE);
    RulePresets::TemplateRule item;
    item.rule.id = 1; item.rule.conds = CondProto | CondDirection; item.rule.SyncName();
    document.rules.push_back(std::move(item));
    return document;
}

class Manager : public Ui::Modal {
protected:
    enum { Filter = 700, List, New, Edit, Copy, Directory, Delete };
    bool ModernStyle() const override { return true; }
    void OnInit() override {
        const auto& m = M();
        SetHeader(LoadStringRes(IDS_TEMPLATE_MANAGER), LoadStringRes(IDS_TEMPLATE_MANAGER_NOTE));
        const int x = m.margin(), w = clientW() - 2 * x;
        int y = headerH() + m.margin();
        EditControl_ = Ui::Modal::Edit(L"", x, y, w, m.editH(), Filter);
        const auto cue = LoadStringRes(IDS_FILTER_LABEL);
        SendMessageW(EditControl_, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(cue.c_str()));
        y += m.editH() + m.gap();
        const int listW = w - m.btnW() - m.gap();
        ListView(x, y, listW, m.Sc(300), List, LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS);
        Columns(Item(List), listW, IDS_TEMPLATE_MANAGER, IDS_TEMPLATE_FILE);
        int by = y;
        for (const auto& button : {std::pair{New, IDS_BTN_NEW}, {Edit, IDS_BTN_EDIT}, {Copy, IDS_BTN_COPY}, {Delete, IDS_BTN_DELETE}}) {
            Button(LoadStringRes(button.second), x + listW + m.gap(), by, m.btnW(), m.btnH(), button.first);
            by += m.btnH() + m.gap();
        }
        y += m.Sc(300) + m.gap();
        HWND directory = ReadOnly(RulePresets::UserTemplateDirectory(), x, y, w, m.editH(), Directory);
        Ui::KeepLeftToRight(directory);
        FitFooter(y + m.editH() + m.section());
        Fill(true); OkCancel(LoadStringRes(IDS_BTN_CLOSE)); ShowWindow(Item(IDCANCEL), SW_HIDE);
    }
    bool OnCommand(int id, int code) override {
        if (id == Filter && code == EN_CHANGE) { Fill(); return true; }
        if (id != New && id != Edit && id != Copy && id != Delete) return false;
        DocumentEditor dialog;
        if (id == New) dialog.document = BlankDocument();
        else {
            const int row = ListView_GetNextItem(Item(List), -1, LVNI_SELECTED);
            if (row < 0 || static_cast<size_t>(row) >= rows_.size()) return true;
            const auto& entry = entries_[rows_[static_cast<size_t>(row)]];
            const std::wstring path = Path(entry);
            if (id == Delete) {
                const auto question = LoadStringResFmt(IDS_TEMPLATE_DELETE_CONFIRM_FMT, path.c_str());
                if (Ui::ShowMessage(hwnd(), question.c_str(), LoadStringRes(IDS_TEMPLATE_MANAGER).c_str(),
                        MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) return true;
                std::wstring errorFile;
                const DWORD error = RulePresets::DeleteTemplate(path, &errorFile);
                if (error != ERROR_SUCCESS) Error(hwnd(), error, errorFile);
                else Fill(true);
                SetFocus(Item(List));
                return true;
            }
            const DWORD error = RulePresets::ReadTemplate(path, dialog.document);
            if (error != ERROR_SUCCESS) { Error(hwnd(), error, path); return true; }
            if (id == Edit) dialog.filename = entry.filename;
            else { dialog.document.sourcePath.clear(); dialog.document.originalBytes.clear(); }
        }
        if (dialog.filename.empty()) dialog.filename = NewFilename();
        if (dialog.Run(hwnd(), inst(), LoadStringRes(IDS_TEMPLATE_MANAGER), 680, 600)) Fill(true);
        return true;
    }
    bool OnNotify(LPNMHDR header, LRESULT& result) override {
        if (header->idFrom != List) return false;
        if (header->code == NM_DBLCLK) { OnCommand(Edit, 0); result = 0; return true; }
        if (header->code == LVN_KEYDOWN && reinterpret_cast<NMLVKEYDOWN*>(header)->wVKey == VK_DELETE) {
            OnCommand(Delete, 0); result = 0; return true;
        }
        if (header->code == LVN_ITEMCHANGED) {
            const int row = ListView_GetNextItem(Item(List), -1, LVNI_SELECTED);
            const bool selected = row >= 0 && static_cast<size_t>(row) < rows_.size();
            Enable(Edit, selected); Enable(Copy, selected); Enable(Delete, selected);
            SetText(Directory, selected ? Path(entries_[rows_[static_cast<size_t>(row)]]) : RulePresets::UserTemplateDirectory());
            result = 0; return true;
        }
        return false;
    }
private:
    HWND EditControl_ = nullptr;
    std::vector<size_t> rows_;
    struct Entry { std::wstring filename, title, executables; bool user = false; };
    std::vector<Entry> entries_;
    static std::wstring Path(const Entry& entry) {
        return (entry.user ? RulePresets::UserTemplateDirectory() : RulePresets::TemplateDirectory()) + L"\\" + entry.filename;
    }
    void Fill(bool reload = false) {
        if (!Item(List)) return;
        rows_.clear(); ListView_DeleteAllItems(Item(List));
        if (reload) {
            entries_.clear();
            for (const bool user : {false, true}) {
                const std::wstring folder = user ? RulePresets::UserTemplateDirectory() : RulePresets::TemplateDirectory();
                WIN32_FIND_DATAW entry{};
                HANDLE search = FindFirstFileW((folder + L"\\*.ini").c_str(), &entry);
                std::vector<std::wstring> names;
                if (search != INVALID_HANDLE_VALUE) {
                    do { if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) names.emplace_back(entry.cFileName); }
                    while (FindNextFileW(search, &entry));
                    const DWORD error = GetLastError(); FindClose(search);
                    if (error != ERROR_NO_MORE_FILES) Error(hwnd(), error, folder);
                } else {
                    const DWORD error = GetLastError();
                    if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) Error(hwnd(), error, folder);
                }
                std::sort(names.begin(), names.end());
                for (const auto& name : names) {
                    TemplateDocument document;
                    const DWORD error = RulePresets::ReadTemplate(folder + L"\\" + name, document);
                    std::wstring title = error == ERROR_SUCCESS
                        ? RulePresets::TemplateText(document, Value(document.settings, L"id")) : name;
                    entries_.push_back({name, std::move(title), Value(document.settings, L"executables"), user});
                }
            }
        }
        const std::wstring filter = FoldCaseCopy(Text(Filter));
        for (size_t i = 0; i < entries_.size(); ++i) {
            const auto& entry = entries_[i];
            const std::wstring file = (entry.user ? L"user_templates\\" : L"templates\\") + entry.filename;
            if (!filter.empty() && FoldCaseCopy(entry.title + L" " + file + L" " + entry.executables).find(filter) == std::wstring::npos)
                continue;
            Row(Item(List), static_cast<int>(rows_.size()), entry.title, file);
            rows_.push_back(i);
        }
        Enable(Edit, false); Enable(Copy, false); Enable(Delete, false);
        SetText(Directory, RulePresets::UserTemplateDirectory());
    }
};

} // анонимное пространство имён

namespace TemplateEditor {

void Run(HWND owner, HINSTANCE instance) {
    Manager dialog;
    dialog.Run(owner, instance, LoadStringRes(IDS_TEMPLATE_MANAGER), 740, 500);
}

bool CreateFromRules(HWND owner, HINSTANCE instance, const std::wstring& appPath,
                     const std::wstring& appName, std::span<const Rule> rules) {
    DocumentEditor dialog;
    const DWORD error = RulePresets::TemplateFromRules(appPath, appName, rules, dialog.document);
    if (error != ERROR_SUCCESS) { Error(owner, error, appPath); return false; }
    dialog.filename = NewFilename();
    return dialog.Run(owner, instance, LoadStringRes(IDS_TEMPLATE_FROM_RULES), 680, 600);
}

} // namespace TemplateEditor
