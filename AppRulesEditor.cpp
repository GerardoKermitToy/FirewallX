#include "TemplateEditor.h"
#include "AppRulesEditor.h"
#include "FileSignature.h"
#include "RuleDialogs.h"
#include "RuleEditor.h"
#include "RuleInheritanceUi.h"
#include "RuleInterfaceUi.h"
#include "NdisBinding.h"
#include "network_interface_watcher.h"
#include "NdisTransport.h"
#include "Settings.h"
#include "StringRes.h"
#include "UiKit.h"
#include <commctrl.h>
#include <netioapi.h>
#include <windowsx.h>
#include <algorithm>
#include <memory>

namespace {

#ifdef FIREWALLX_TEST_SOCKS
std::wstring wintunSignatureTestPath;
#endif

// Список правил и расшифровка используют общие метрики редакторов.
class Editor : public Ui::Modal {
public:
    std::wstring appPath, appName;
    bool global = false;
    bool postapp = false;
    bool interfaceGroup = false;
    bool regexPath = false;
    uint64_t selectedRuleId = 0;
    std::vector<Rule> rules;
    bool inheritanceAvailable = false;
    RuleInheritance inheritance = RuleInheritance::Default;
    bool preferredInterfaceAvailable = false;
    std::wstring preferredInterface;
    bool blockOtherInterfaces = false;
    bool interfaceBindingAvailable = false;
    bool excludeTransit = false;
    bool originalExcludeTransit = false;
    bool reverseTraffic = false;
    bool originalReverseTraffic = false;
    bool templateMode = false, serviceTemplate = false;
    struct TemplateRuleState { bool bindServices = false; uint64_t originalId = 0; };
    std::map<uint64_t, TemplateRuleState> templateRules;
    uint64_t nextTemplateId = 1;
    RuleStore* store = nullptr;
    AppSocksSetting socks;
    ~Editor() override { CancelSocks(); }

protected:
    enum {
        IDC_LIST = 400, IDC_NEW, IDC_EDIT, IDC_DUP, IDC_DEL,
        IDC_UP, IDC_DOWN, IDC_ORDER, IDC_SCOPE, IDC_EXPLAIN, IDC_INHERITANCE, IDC_INHERITANCE_NEVER,
        IDC_PREFERRED_INTERFACE, IDC_EXCLUDE_TRANSIT, IDC_BLOCK_OTHER_INTERFACES, IDC_REVERSE_TRAFFIC,
        IDC_SOCKS_ENABLE, IDC_SOCKS_ENDPOINT, IDC_SOCKS_IPV6, IDC_SOCKS_USERNAME, IDC_SOCKS_PASSWORD, IDC_SOCKS_READY,
        IDC_TEMPLATE_EXPORT
    };

    bool ModernStyle() const override { return true; }
    bool StyledFooter() const override { return true; }
    int InitialFocusId() const override { return rules.empty() ? IDC_NEW : IDC_LIST; }

    void OnInit() override {
        originalSocks_ = socks;
        originalPreferredInterface_ = preferredInterface;
        originalBlockOtherInterfaces_ = blockOtherInterfaces;
        const auto& m = M();
        interfaces_.Watch(hwnd(), [this] {
            interfaces_.Refresh(rules);
            RefreshPreferredInterfaces();
            InvalidateRect(Item(IDC_LIST), nullptr, TRUE);
        });

        UINT headerStrId, descStrId;
        if (interfaceGroup) {
            headerStrId = 0;
            descStrId = IDS_INTERFACE_DESC;
        } else if (global) {
            headerStrId = IDS_APPED_GLOBAL_HEADER;
            descStrId = IDS_APPED_GLOBAL_DESC;
        } else if (postapp) {
            headerStrId = IDS_RULE_POSTAPP_APP;
            descStrId = IDS_APPED_POSTAPP_DESC;
        } else {
            headerStrId = 0;
            descStrId = regexPath ? IDS_APP_REGEX_NOTE : IDS_APPED_APP_DESC;
        }

        SetHeaderApp((interfaceGroup || regexPath) ? std::wstring() : appPath,
                     regexPath ? LoadStringResFmt(IDS_APP_REGEX_NAME_FMT, appPath.c_str()) :
                     (global || postapp) ? LoadStringRes(headerStrId) : appName,
                     LoadStringRes(templateMode ? IDS_TEMPLATE_RULE_NOTE : descStrId));

        const int x = m.margin();
        const int w = clientW() - 2 * m.margin();
        int y = headerH() + m.margin();

        if (interfaceGroup) {
            Check(LoadStringRes(IDS_INTERFACE_EXCLUDE_TRANSIT), x, y, w, m.editH(), IDC_EXCLUDE_TRANSIT);
            SetChecked(IDC_EXCLUDE_TRANSIT, excludeTransit);
            Enable(IDC_EXCLUDE_TRANSIT, interfaceBindingAvailable);
            y += m.editH() + m.gapS();
            Check(LoadStringRes(IDS_INTERFACE_REVERSE_TRAFFIC), x, y, w, m.editH(), IDC_REVERSE_TRAFFIC);
            SetChecked(IDC_REVERSE_TRAFFIC, reverseTraffic);
            Enable(IDC_REVERSE_TRAFFIC, interfaceBindingAvailable);
            y += m.editH() + m.section();
        }
        if (preferredInterfaceAvailable) {
            y += SectionHeader(LoadStringRes(IDS_APP_INTERFACE_LABEL), x, y, w);
            Combo(x, y, w, m.editH() * 8, IDC_PREFERRED_INTERFACE);
            y += m.editH() + m.gapS();
            Check(LoadStringRes(IDS_APP_INTERFACE_BLOCK_OTHERS), x, y, w, m.editH(), IDC_BLOCK_OTHER_INTERFACES);
            SetChecked(IDC_BLOCK_OTHER_INTERFACES, blockOtherInterfaces);
            Enable(IDC_BLOCK_OTHER_INTERFACES, !preferredInterface.empty());
            y += m.editH() + m.section();
            RefreshPreferredInterfaces();
        }
        if (preferredInterfaceAvailable) {
            y += SectionHeader(LoadStringRes(IDS_SOCKS_SECTION), x, y, w);
            const int credentialW = (w - m.gap()) / 2;
            const int passwordX = x + credentialW + m.gap();
            const int passwordW = w - credentialW - m.gap();
            const int enableW = m.Sc(72);
            const int ipv6W = m.Sc(60);
            const int ipv6X = x + enableW + (passwordX - x - enableW - ipv6W) / 2;
            Check(LoadStringRes(IDS_SOCKS_ENABLE), x, y, enableW, m.editH(), IDC_SOCKS_ENABLE);
            Check(LoadStringRes(IDS_SOCKS_IPV6), ipv6X, y, ipv6W, m.editH(), IDC_SOCKS_IPV6);
            LtrEdit(socks.endpoint.c_str(), passwordX, y, passwordW, m.editH(), IDC_SOCKS_ENDPOINT);
            SetChecked(IDC_SOCKS_IPV6, socks.ipv6);
            y += m.editH() + m.gapS();
            Edit(socks.username, x, y, credentialW, m.editH(), IDC_SOCKS_USERNAME);
            Edit(socks.password, passwordX, y, passwordW, m.editH(), IDC_SOCKS_PASSWORD);
            const struct { int id; UINT text; } cues[] = {
                {IDC_SOCKS_ENDPOINT, IDS_SOCKS_ENDPOINT},
                {IDC_SOCKS_USERNAME, IDS_SOCKS_USERNAME},
                {IDC_SOCKS_PASSWORD, IDS_SOCKS_PASSWORD},
            };
            for (const auto& cue : cues) {
                const auto text = LoadStringRes(cue.text);
                SendMessageW(Item(cue.id), EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
            }
            y += m.editH() + m.section();
        }
        if (inheritanceAvailable) {
            y += SectionHeader(LoadStringRes(IDS_INHERITANCE_SECTION), x, y, w);
            y += CheckPair(LoadStringRes(IDS_INHERITANCE_ENABLED), LoadStringRes(IDS_INHERITANCE_NEVER),
                           x, y, w, IDC_INHERITANCE, IDC_INHERITANCE_NEVER);
            RuleInheritanceUi::Set(Item(IDC_INHERITANCE), Item(IDC_INHERITANCE_NEVER), inheritance);
            y += m.gapS();
            const std::wstring note = LoadStringRes(IDS_INHERITANCE_NOTE);
            const int noteH = std::max(m.labelH(), TextHeight(note, w));
            Note(note, x, y, w, noteH);
            y += noteH + m.section();
        }
        y += SectionHeader(LoadStringRes(IDS_APPED_SECTION_RULES), x, y, w);

        // Высоту списка считаем от остатка: нижние блоки фиксированы, всё
        // свободное место достаётся списку — пустых провалов не остаётся.
        const int btnW     = m.btnW();
        const int listW    = w - btnW - m.gap();
        const int okTop    = clientH() - m.margin() - m.btnH();
        const int explainH = m.Sc(126);
        const int capH     = m.labelH() + m.gapS();
        const int navH     = m.btnH() + m.section();
        int listH = okTop - m.section() - y - (navH + capH + explainH);
        if (listH < m.Sc(130)) listH = m.Sc(130);

        ListView(x, y, listW, listH, IDC_LIST,
                 LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS);
        HWND lv = Item(IDC_LIST);
        ListView_SetExtendedListViewStyle(lv, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT |
                                              LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
        ListView_SetBkColor(lv, colors().surface);
        ListView_SetTextBkColor(lv, colors().surface);
        if (HWND header = ListView_GetHeader(lv))
            SendMessageW(header, WM_SETFONT, reinterpret_cast<WPARAM>(semibold()), TRUE);
        const struct { UINT id; int w; int fmt; } cols[] = {
            { IDS_APPED_COL_NUM,    44, LVCFMT_LEFT },
            { IDS_APPED_COL_RULE,    0, LVCFMT_LEFT },
            { IDS_APPED_COL_ACTION, 96, LVCFMT_LEFT },
        };
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM | LVCF_FMT;
        for (int i = 0; i < 3; ++i) {
            std::wstring title = LoadStringRes(cols[i].id);
            col.iSubItem = i;
            col.fmt = cols[i].fmt;
            col.pszText = title.data();
            col.cx = cols[i].w ? m.Sc(cols[i].w)
                               : listW - m.Sc(44) - m.Sc(96) - m.Sc(26);
            ListView_InsertColumn(lv, i, &col);
        }

        int by = y;
        const int bx = x + listW + m.gap();
        Button(LoadStringRes(IDS_BTN_NEW),    bx, by, btnW, m.btnH(), IDC_NEW);
        by += m.btnH() + m.gapS();
        Button(LoadStringRes(IDS_BTN_EDIT),   bx, by, btnW, m.btnH(), IDC_EDIT);
        by += m.btnH() + m.gapS();
        Button(LoadStringRes(IDS_BTN_COPY),   bx, by, btnW, m.btnH(), IDC_DUP);
        by += m.btnH() + m.gapS();
        Button(LoadStringRes(IDS_BTN_DELETE), bx, by, btnW, m.btnH(), IDC_DEL);
        y += listH + m.gap();

        const int navW = m.btnWNarrow();
        Button(LoadStringRes(IDS_BTN_UP),   x, y, navW, m.btnH(), IDC_UP);
        Button(LoadStringRes(IDS_BTN_DOWN), x + navW + m.gap(), y,
               navW, m.btnH(), IDC_DOWN);
        // Вторичная подпись занимает оставшееся место справа от кнопок;
        // слишком длинный текст обрезается с многоточием в Ui::Modal::Note.
        Note(LoadStringRes(IDS_APPED_HINT_ORDER),
             x + 2 * (navW + m.gap()) + m.gap(), y + m.Sc(6),
             w - 2 * (navW + m.gap()) - m.gap(), m.labelH(), IDC_ORDER);
        y += m.btnH() + m.section();

        // Заголовок второго раздела и приоритет выбранного правила стоят на
        // одной линии: линия-разделитель заполняет промежуток между ними.
        const int noteW = m.Sc(214);
        const int capY = y;
        y += SectionHeader(LoadStringRes(IDS_APPED_SECTION_EXPLAIN),
                           x, capY, w - noteW - m.gap());
        Note(L"", x + w - noteW, capY, noteW, m.labelH(), IDC_SCOPE, SS_RIGHT);

        Link(x, y, w, explainH, IDC_EXPLAIN);
        FitFooter(y + explainH + m.gap());
        if (!templateMode && !global && !postapp && !interfaceGroup && !regexPath) {
            const int linkMaxW = w - 2 * (m.btnW() + m.gap());
            const std::wstring caption = L"<a>" + LoadStringRes(IDS_TEMPLATE_FROM_RULES) + L"</a>";
            const HWND link = Add(WC_LINK, caption.c_str(), WS_TABSTOP | LWS_NOPREFIX, 0,
                x, clientH() - m.margin() - m.btnH(), linkMaxW, m.btnH(), IDC_TEMPLATE_EXPORT);
            SIZE size{};
            SendMessageW(link, LM_GETIDEALSIZE, linkMaxW, reinterpret_cast<LPARAM>(&size));
            const int linkH = std::min(m.btnH(), static_cast<int>(size.cy));
            // Нижний отступ ссылки совпадает с отступом кнопок «ОК» и «Отмена».
            SetWindowPos(link, nullptr, x, clientH() - m.margin() - linkH,
                std::min(linkMaxW, static_cast<int>(size.cx) + m.Sc(4)), linkH, SWP_NOZORDER);
        }

        Fill();
        if (!rules.empty()) {
            const auto selected = std::find_if(rules.begin(), rules.end(), [this](const Rule& rule) {
                return selectedRuleId != 0 && rule.id == selectedRuleId;
            });
            SelectRow(selected == rules.end() ? 0 : static_cast<int>(selected - rules.begin()));
        }
        OkCancel();
        if (preferredInterfaceAvailable) {
            UpdateSocksControls();
            if (socks.enabled) StartSocks();
        }
    }

    bool OnOk() override {
        if (!CanCancel()) return false;
        if (preferredInterfaceAvailable && !socks.enabled) {
            ReadSocksFields();
            std::wstring error;
            if (!store->SetSocksProxy(socks, nullptr, error)) {
                ShowSocksError(error);
                return false;
            }
        }
        if (preferredInterfaceAvailable && originalSocks_.enabled)
            store->StopUnusedSocksProxy(originalSocks_);
        return true;
    }

    bool CanCancel() const override { return socksThread_ == nullptr && !restoringSocks_; }
    bool OnCancel() override {
        if (!preferredInterfaceAvailable ||
            (store->GetSocksProxy(appPath) == originalSocks_ &&
             store->GetPreferredInterface(appPath) == originalPreferredInterface_ &&
             store->GetBlockOtherInterfaces(appPath) == originalBlockOtherInterfaces_)) return true;
        if (originalSocks_.enabled) {
            // Исходный туннель не останавливали; адреса всё равно читаем заново.
            StartSocks(true);
            return false;
        }
        restoringSocks_ = true;
        UpdateSocksControls();
        std::wstring error;
        const bool restored = RestoreSocks(nullptr, error);
        if (!restored) ShowSocksError(error);
        restoringSocks_ = false;
        UpdateSocksControls();
        return restored;
    }

    bool OnCommand(int id, int code) override {
        if (!CanCancel() && id != IDC_SOCKS_READY) return true;
        switch (id) {
        case IDC_SOCKS_READY:
            FinishSocks();
            return true;
        case IDC_SOCKS_ENABLE:
            if (code == BN_CLICKED && !socksThread_) {
                if (socks.enabled) {
                    auto disabled = socks;
                    disabled.enabled = false;
                    std::wstring error;
                    // При отмене исходный туннель понадобится снова. Его Stop
                    // откладываем до OK, но source-политику снимаем немедленно.
                    const bool preserve = IsOriginalSocks(socks);
                    if (!store->SetSocksProxy(disabled, nullptr, error, !preserve)) ShowSocksError(error);
                    socks = store->GetSocksProxy(appPath);
                    UpdateSocksControls();
                } else StartSocks();
            }
            return true;
        case IDC_REVERSE_TRAFFIC:
            if (code == BN_CLICKED) reverseTraffic = Checked(id);
            return true;
        case IDC_EXCLUDE_TRANSIT:
            if (code == BN_CLICKED) excludeTransit = Checked(id);
            return true;
        case IDC_BLOCK_OTHER_INTERFACES:
            if (code == BN_CLICKED) {
                if (socks.enabled) {
                    auto changed = socks;
                    changed.blockOtherInterfaces = Checked(id);
                    std::wstring error;
                    if (!store->SetSocksProxy(changed, nullptr, error)) ShowSocksError(error);
                    socks = store->GetSocksProxy(appPath);
                    UpdateSocksControls();
                } else blockOtherInterfaces = Checked(id);
            }
            return true;
        case IDC_PREFERRED_INTERFACE:
            if (code == CBN_SELCHANGE) {
                const LRESULT selected = SendMessageW(Item(id), CB_GETCURSEL, 0, 0);
                if (selected >= 0 && static_cast<size_t>(selected) < preferredChoices_.size()) {
                    preferredInterface = preferredChoices_[static_cast<size_t>(selected)];
                    Enable(IDC_BLOCK_OTHER_INTERFACES, !preferredInterface.empty());
                }
            }
            return true;
        case IDC_INHERITANCE:
        case IDC_INHERITANCE_NEVER:
            if (code == BN_CLICKED)
                inheritance = RuleInheritanceUi::Selected(Item(IDC_INHERITANCE), Item(IDC_INHERITANCE_NEVER));
            return true;
        case IDC_NEW: {
            Rule r;
            if (interfaceGroup)
                r.scope = RuleScope::Interface;
            else if (global)
                r.scope = RuleScope::Global;
            else if (postapp)
                r.scope = RuleScope::PostApp;
            else
                r.scope = regexPath ? RuleScope::AppRegex : RuleScope::App;
            r.appPath = (global || postapp) ? std::wstring() : appPath;
            r.appName = appName;
            r.proto   = Proto::Tcp;
            r.dir     = Dir::Out;
            // CondProto задан явно: снятое условие означало бы «любой протокол»,
            // а новое правило разумнее начинать с конкретного.
            r.conds   = CondProto | CondDirection;
            r.action  = RuleAction::Allow;
            r.enabled = true;
            r.autoName = true;
            r.priority = static_cast<int>(rules.size());
            r.SyncName();
            if (templateMode) {
                r.id = nextTemplateId++;
                templateRules[r.id].bindServices = serviceTemplate;
                if (serviceTemplate) r.conds |= CondService;
            }
            if (EditRule(r, false)) {
                SyncInheritance();
                rules.push_back(std::move(r));
                if (templateMode) RenumberTemplateRules();
                Fill();
                SelectRow(static_cast<int>(rules.size()) - 1);
            }
            return true;
        }
        case IDC_EDIT: {
            const int sel = Selected();
            if (sel < 0) return true;
            Rule& r = rules[static_cast<size_t>(sel)];
            if (EditRule(r, true)) {
                SyncInheritance();
                Fill();
                SelectRow(sel);
            }
            return true;
        }
        case IDC_DUP: {
            const int sel = Selected();
            if (sel < 0) return true;
            Rule r = rules[static_cast<size_t>(sel)];
            const auto state = templateMode ? templateRules[r.id] : TemplateRuleState{};
            r.id = templateMode ? nextTemplateId++ : 0; // Копия — новое правило.
            if (templateMode) templateRules[r.id] = state;
            if (r.autoName) r.SyncName();
            else            r.name += LoadStringRes(IDS_APPED_COPY_SUFFIX);
            rules.insert(rules.begin() + sel + 1, std::move(r));
            if (templateMode) RenumberTemplateRules();
            Fill();
            SelectRow(sel + 1);
            return true;
        }
        case IDC_DEL: {
            const int sel = Selected();
            if (sel < 0) return true;
            // Подтверждения нет: правки живут в локальном списке и попадают
            // в хранилище только по «OK», а «Отмена» отбрасывает их целиком.
            // Удаляем только одну строку, чтобы не сбрасывать прокрутку списка.
            HWND lv = Item(IDC_LIST);
            loading_ = true;
            SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
            rules.erase(rules.begin() + sel);
            if (templateMode) RenumberTemplateRules();
            interfaces_.Refresh(rules);
            ListView_DeleteItem(lv, sel);
            for (int row = sel; row < static_cast<int>(rules.size()); ++row) {
                rules[static_cast<size_t>(row)].priority = row;
                const std::wstring num = std::to_wstring(row + 1);
                ListView_SetItemText(lv, row, 0, const_cast<LPWSTR>(num.c_str()));
            }
            SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
            InvalidateRect(lv, nullptr, TRUE);
            loading_ = false;
            SelectRow(sel < static_cast<int>(rules.size())
                        ? sel : static_cast<int>(rules.size()) - 1);
            return true;
        }
        case IDC_UP:
        case IDC_DOWN: {
            const int sel = Selected();
            if (sel < 0) return true;
            const int dst = sel + (id == IDC_UP ? -1 : 1);
            if (dst < 0 || dst >= static_cast<int>(rules.size())) return true;
            std::swap(rules[static_cast<size_t>(sel)], rules[static_cast<size_t>(dst)]);
            if (templateMode) RenumberTemplateRules();
            Fill();
            SelectRow(dst);
            return true;
        }
        default:
            (void)code;
            return false;
        }
    }

    bool OnNotify(LPNMHDR hdr, LRESULT& res) override {
        if (hdr->idFrom == IDC_TEMPLATE_EXPORT &&
            (hdr->code == NM_CLICK || hdr->code == NM_RETURN)) {
            if (CanCancel()) TemplateEditor::CreateFromRules(hwnd(), inst(), appPath, appName, rules);
            res = 0;
            return true;
        }
        if (hdr->idFrom == IDC_EXPLAIN &&
            (hdr->code == NM_CLICK || hdr->code == NM_RETURN)) {
            const int sel = Selected();
            if (sel >= 0) {
                auto* link = reinterpret_cast<PNMLINK>(hdr);
                Rule& r = rules[static_cast<size_t>(sel)];
                if (RuleDialogs::FollowLink(hwnd(), inst(), r, link->item.szID)) {
                    if (templateMode && wcscmp(link->item.szID, RuleLink::kService) == 0)
                        templateRules[r.id].bindServices = false;
                    if (r.autoName) r.SyncName();
                    Fill();
                    SelectRow(sel);
                }
            }
            res = 0;
            return true;
        }
        if (hdr->idFrom == IDC_LIST && hdr->code == NM_CUSTOMDRAW) {
            auto* cd = reinterpret_cast<LPNMLVCUSTOMDRAW>(hdr);
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) {
                res = CDRF_NOTIFYITEMDRAW;
                return true;
            }
            if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                res = CDRF_NOTIFYSUBITEMDRAW;
                return true;
            }
            if (cd->nmcd.dwDrawStage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
                const int row = static_cast<int>(cd->nmcd.dwItemSpec);
                const bool selected = (ListView_GetItemState(Item(IDC_LIST), row, LVIS_SELECTED) &
                                       LVIS_SELECTED) != 0;
                if (!selected && row >= 0 && row < static_cast<int>(rules.size())) {
                    const Rule& rule = rules[static_cast<size_t>(row)];
                    cd->clrTextBk = row & 1 ? colors().alternate : colors().surface;
                    cd->clrText = !rule.enabled ? colors().secondary
                        : cd->iSubItem == 2 ? (rule.blocks() ? colors().block : colors().allow)
                                           : colors().text;
                    if (cd->iSubItem == 2) SelectObject(cd->nmcd.hdc, semibold());
                }
                if (row >= 0 && row < static_cast<int>(rules.size()) &&
                    (interfaces_.Unavailable(rules[static_cast<size_t>(row)]) ||
                     rules[static_cast<size_t>(row)].GeoIpUnavailable()))
                    cd->clrText = colors().block;
                res = CDRF_NEWFONT;
                return true;
            }
            res = CDRF_DODEFAULT;
            return true;
        }
        if (hdr->idFrom == IDC_LIST && hdr->code == NM_DBLCLK) {
            OnCommand(IDC_EDIT, 0);
            res = 0;
            return true;
        }
        // Del в списке равнозначен кнопке «Удалить»
        if (hdr->idFrom == IDC_LIST && hdr->code == LVN_KEYDOWN) {
            auto* kd = reinterpret_cast<LPNMLVKEYDOWN>(hdr);
            if (kd->wVKey == VK_DELETE) {
                OnCommand(IDC_DEL, 0);
                res = 0;
                return true;
            }
            return false;
        }
        if (hdr->idFrom == IDC_LIST && hdr->code == LVN_ITEMCHANGED) {
            auto* nl = reinterpret_cast<LPNMLISTVIEW>(hdr);
            if (!loading_ && (nl->uChanged & LVIF_STATE)) {
                if ((nl->uOldState ^ nl->uNewState) & LVIS_STATEIMAGEMASK) {
                    const bool on = ((nl->uNewState & LVIS_STATEIMAGEMASK) >> 12) == 2;
                    if (nl->iItem >= 0 && nl->iItem < static_cast<int>(rules.size())) {
                        rules[static_cast<size_t>(nl->iItem)].enabled = on;
                        ListView_RedrawItems(Item(IDC_LIST), nl->iItem, nl->iItem);
                    }
                }
                if ((nl->uOldState ^ nl->uNewState) & LVIS_SELECTED)
                    SyncSelection();
            }
            res = 0;
            return true;
        }
        return false;
    }

private:
    bool loading_ = false;
    RuleInterfaceUi interfaces_;
    std::vector<std::wstring> preferredChoices_;
    HANDLE socksThread_ = nullptr, socksCancel_ = nullptr;
    AppSocksSetting startingSocks_, originalSocks_;
    std::wstring originalPreferredInterface_;
    bool originalBlockOtherInterfaces_ = false, restoringSocks_ = false;
    bool socksSignatureFailed_ = false;
    SocksProxy::Addresses socksAddresses_;
    DWORD socksError_ = ERROR_SUCCESS;

    void RenumberTemplateRules() {
        for (size_t i = 0; i < rules.size(); ++i) rules[i].priority = static_cast<int>(i);
    }

    bool EditRule(Rule& rule, bool editing) {
        bool binding = templateMode && templateRules[rule.id].bindServices;
        const bool accepted = RuleEditor::Run(hwnd(), inst(), rule, editing, {},
            inheritanceAvailable ? &inheritance : nullptr, false,
            serviceTemplate ? &binding : nullptr, templateMode);
        if (accepted && templateMode) templateRules[rule.id].bindServices = binding;
        return accepted;
    }

    void ShowSocksError(const std::wstring& error) {
        const auto text = error.empty() ? LoadStringResFmt(IDS_SOCKS_ERROR_FMT, ERROR_INVALID_STATE,
            FormatWinError(ERROR_INVALID_STATE).c_str()) : error;
        Ui::ShowMessage(hwnd(), text.c_str(), LoadStringRes(IDS_ERROR_TITLE).c_str(), MB_ICONERROR);
    }

    bool IsOriginalSocks(const AppSocksSetting& setting) const {
        std::wstring originalName, currentName;
        return originalSocks_.enabled && SocksProxy::InterfaceName(originalSocks_, originalName) &&
            SocksProxy::InterfaceName(setting, currentName) && originalName == currentName;
    }

    bool RestoreSocks(const SocksProxy::Addresses* ready, std::wstring& error) {
        return store->RestoreSocksProxy(originalSocks_, originalPreferredInterface_,
                                        originalBlockOtherInterfaces_, ready, error);
    }

    void ReadSocksFields() {
        socks.endpoint = Text(IDC_SOCKS_ENDPOINT);
        socks.username = Text(IDC_SOCKS_USERNAME);
        socks.password = Text(IDC_SOCKS_PASSWORD);
        socks.ipv6 = Checked(IDC_SOCKS_IPV6);
    }

    void UpdateSocksControls() {
        const bool busy = !CanCancel();
        const bool locked = busy || socks.enabled;
        for (int id : {IDC_SOCKS_ENDPOINT, IDC_SOCKS_USERNAME, IDC_SOCKS_PASSWORD, IDC_SOCKS_IPV6})
            Enable(id, !locked);
        Enable(IDC_SOCKS_ENABLE, !busy);
        SetChecked(IDC_SOCKS_ENABLE, socks.enabled && !busy);
        Enable(IDC_PREFERRED_INTERFACE, !locked);
        SetChecked(IDC_BLOCK_OTHER_INTERFACES, socks.enabled ? socks.blockOtherInterfaces : blockOtherInterfaces);
        Enable(IDC_BLOCK_OTHER_INTERFACES, !busy && (socks.enabled || !preferredInterface.empty()));
        const int editorControls[] = {IDOK, IDCANCEL, IDC_NEW, IDC_LIST, IDC_EXPLAIN, IDC_TEMPLATE_EXPORT,
            IDC_INHERITANCE, IDC_INHERITANCE_NEVER};
        for (int id : editorControls) Enable(id, !busy);
        SyncSelection();
        if (HMENU menu = GetSystemMenu(hwnd(), FALSE)) {
            EnableMenuItem(menu, SC_CLOSE, MF_BYCOMMAND | (busy ? MF_GRAYED : MF_ENABLED));
            DrawMenuBar(hwnd());
        }
    }

    static DWORD WINAPI PrepareSocks(void* argument) {
        auto* self = static_cast<Editor*>(argument);
        std::wstring path = ModuleDirFile(L"wintun.dll");
#ifdef FIREWALLX_TEST_SOCKS
        if (!wintunSignatureTestPath.empty()) path = wintunSignatureTestPath;
#endif
        self->socksSignatureFailed_ = false;
        const DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            self->socksError_ = GetLastError();
        } else if (attributes & FILE_ATTRIBUTE_DIRECTORY) {
            self->socksError_ = ERROR_DIRECTORY;
        } else {
            // Подпись проверяем раньше адреса прокси и любых действий с туннелем.
            // Дескриптор не даёт заменить DLL до завершения подготовки.
            FileSignature::TrustedFile wintun(path);
            self->socksSignatureFailed_ = !wintun;
            self->socksError_ = self->socksSignatureFailed_ ? ERROR_INVALID_IMAGE_HASH
                : SocksProxy::Prepare(self->startingSocks_, self->socksCancel_, self->socksAddresses_);
        }
        PostMessageW(self->hwnd(), WM_COMMAND, IDC_SOCKS_READY, 0);
        return 0;
    }

    void CancelSocks() {
        if (socksCancel_) SetEvent(socksCancel_);
        if (socksThread_) {
            WaitForSingleObject(socksThread_, INFINITE);
            CloseHandle(socksThread_);
            socksThread_ = nullptr;
        }
        if (socksCancel_) { CloseHandle(socksCancel_); socksCancel_ = nullptr; }
    }

    void StartSocks(bool restore = false) {
        if (!restore) ReadSocksFields();
        startingSocks_ = restore ? originalSocks_ : socks;
        startingSocks_.enabled = true;
        if (!restore) socks.enabled = false;
        SetChecked(IDC_SOCKS_ENABLE, false);
        restoringSocks_ = restore;
        socksCancel_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (socksCancel_) socksThread_ = CreateThread(nullptr, 0, PrepareSocks, this, 0, nullptr);
        if (!socksThread_) {
            const DWORD error = GetLastError();
            CancelSocks();
            ShowSocksError(LoadStringResFmt(IDS_SOCKS_ERROR_FMT, error, FormatWinError(error).c_str()));
            restoringSocks_ = false;
        }
        UpdateSocksControls();
    }

    void FinishSocks() {
        if (!socksThread_) return;
        WaitForSingleObject(socksThread_, INFINITE);
        // Дескриптор остаётся признаком занятости до сохранения и обработки ошибки.
        std::wstring error;
        const bool restored = restoringSocks_;
        const bool applied = socksError_ == ERROR_SUCCESS && (restored
            ? RestoreSocks(&socksAddresses_, error)
            : store->SetSocksProxy(startingSocks_, &socksAddresses_, error));
        if (applied) {
            socks = startingSocks_;
            preferredInterface.clear();
            blockOtherInterfaces = false;
            RefreshPreferredInterfaces();
        } else {
            // Подготовка уже могла запустить процесс. После отказа политики или БД
            // убираем только неиспользуемый туннель; исходный нужен для отмены.
            if (socksError_ == ERROR_SUCCESS && !IsOriginalSocks(startingSocks_))
                store->StopUnusedSocksProxy(startingSocks_);
            if (error.empty()) {
                if (socksSignatureFailed_) error = LoadStringRes(IDS_SOCKS_WINTUN_SIGNATURE);
                else if (socksError_ == ERROR_INVALID_PARAMETER) error = LoadStringRes(IDS_SOCKS_INVALID);
                else error = LoadStringResFmt(IDS_SOCKS_ERROR_FMT, socksError_, FormatWinError(socksError_).c_str());
            }
            ShowSocksError(error);
        }
        CloseHandle(socksThread_);
        socksThread_ = nullptr;
        CloseHandle(socksCancel_);
        socksCancel_ = nullptr;
        restoringSocks_ = false;
        UpdateSocksControls();
        if (restored && applied) EndCancel();
    }

    void RefreshPreferredInterfaces() {
        if (!preferredInterfaceAvailable) return;
        HWND combo = Item(IDC_PREFERRED_INTERFACE);
        if (!combo) return;
        preferredChoices_.clear();
        preferredChoices_.emplace_back();
        const auto snapshot = net::SharedNetworkInterfaces().GetSnapshot();
        MIB_UNICASTIPADDRESS_TABLE* addresses = nullptr;
        if (snapshot && GetUnicastIpAddressTable(AF_UNSPEC, &addresses) == NO_ERROR) {
            const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(addresses, FreeMibTable);
            for (const auto& entry : snapshot->interfaces) {
                if (!entry.up || !entry.luid || entry.name.empty()) continue;
                // Link-local IPv6 не делает интерфейс пригодным для обычного исходящего трафика.
                const bool hasSource = std::any_of(addresses->Table, addresses->Table + addresses->NumEntries,
                    [&entry](const auto& row) {
                        return row.InterfaceLuid.Value == entry.luid && !row.SkipAsSource &&
                            (row.Address.si_family == AF_INET ||
                             (row.Address.si_family == AF_INET6 && !IN6_IS_ADDR_LINKLOCAL(&row.Address.Ipv6.sin6_addr)));
                    });
                if (hasSource) preferredChoices_.push_back(entry.name);
            }
        }
        std::sort(preferredChoices_.begin() + 1, preferredChoices_.end(), [](const auto& a, const auto& b) {
            return CompareNoCase(a, b) < 0;
        });
        SendMessageW(combo, WM_SETREDRAW, FALSE, 0);
        SendMessageW(combo, CB_RESETCONTENT, 0, 0);
        int selected = 0;
        for (size_t i = 0; i < preferredChoices_.size(); ++i) {
            const auto& name = preferredChoices_[i];
            const std::wstring text = i ? name : LoadStringRes(IDS_APP_INTERFACE_DEFAULT);
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
            if (name == preferredInterface) selected = static_cast<int>(i);
        }
        if (!preferredInterface.empty() && !selected) {
            // Пропавший выбор сохраняется, а не превращается в «По умолчанию».
            const std::wstring text = LoadStringResFmt(IDS_APP_INTERFACE_OFFLINE_FMT, preferredInterface.c_str());
            selected = static_cast<int>(preferredChoices_.size());
            preferredChoices_.push_back(preferredInterface);
            SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }
        SendMessageW(combo, CB_SETCURSEL, selected, 0);
        SendMessageW(combo, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(combo, nullptr, TRUE);
    }

    void SyncInheritance() {
        if (inheritanceAvailable)
            RuleInheritanceUi::Set(Item(IDC_INHERITANCE), Item(IDC_INHERITANCE_NEVER), inheritance);
    }

    int Selected() const {
        HWND lv = Item(IDC_LIST);
        const int i = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
        return (i >= 0 && i < static_cast<int>(rules.size())) ? i : -1;
    }
    void SelectRow(int i) {
        if (i < 0 || i >= static_cast<int>(rules.size())) { SyncSelection(); return; }
        ListView_SetItemState(Item(IDC_LIST), i, LVIS_SELECTED | LVIS_FOCUSED,
                              LVIS_SELECTED | LVIS_FOCUSED);
        ListView_EnsureVisible(Item(IDC_LIST), i, FALSE);
        SetFocus(Item(IDC_LIST));      // Del подряд: фокус остаётся в списке
        SyncSelection();
    }
    void Fill() {
        interfaces_.Refresh(rules);
        loading_ = true;
        HWND lv = Item(IDC_LIST);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        ListView_DeleteAllItems(lv);
        int row = 0;
        for (Rule& r : rules) {
            if (!templateMode) r.priority = row; // Приоритет шаблона сохраняется до перестановки.
            NormalizeRuleConds(r);              // страховка после правок
            const std::wstring num = std::to_wstring(row + 1);
            LVITEMW it{};
            it.mask = LVIF_TEXT;
            it.iItem = row;
            it.pszText = const_cast<LPWSTR>(num.c_str());
            ListView_InsertItem(lv, &it);
            ListView_SetItemText(lv, row, 1, const_cast<LPWSTR>(r.name.c_str()));
            const std::wstring act = r.ActionTextRu();
            ListView_SetItemText(lv, row, 2, const_cast<LPWSTR>(act.c_str()));
            ListView_SetCheckState(lv, row, r.enabled ? TRUE : FALSE);
            ++row;
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(lv, nullptr, TRUE);
        loading_ = false;
        SyncSelection();
    }
    void SyncSelection() {
        const int sel = Selected();
        const bool has = sel >= 0;
        const bool editable = has && CanCancel();
        Enable(IDC_EDIT, editable);
        Enable(IDC_DUP,  editable);
        Enable(IDC_DEL,  editable);
        Enable(IDC_UP,   editable && sel > 0);
        Enable(IDC_DOWN, editable && sel + 1 < static_cast<int>(rules.size()));
        Enable(IDC_TEMPLATE_EXPORT, !rules.empty() && CanCancel());

        if (has) {
            const Rule& r = rules[static_cast<size_t>(sel)];
            SetText(IDC_SCOPE, RuleScopeLine(r));
            SetLinkText(IDC_EXPLAIN, RuleExplainMarkup(r), true);
        } else {
            SetText(IDC_SCOPE, std::wstring());
            SetLinkText(IDC_EXPLAIN, LoadStringRes(IDS_APPED_NO_RULE_SELECTED));
        }
    }
};

#ifdef FIREWALLX_TEST_VERDICTS
void (*bindingTestHandler)(const std::wstring&) = nullptr;
#endif

struct BindingUpdate {
    std::wstring name;
};

DWORD WINAPI ApplyBindingUpdate(void* argument) noexcept {
    std::unique_ptr<BindingUpdate> update(static_cast<BindingUpdate*>(argument));
    try {
        HRESULT status = ndis_binding::ApplyInterfaceBinding(update->name);
        if (status == S_FALSE) status = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        if (FAILED(status)) {
            Ui::ShowMessage(nullptr, LoadStringResFmt(IDS_INTERFACE_EXCLUDE_APPLY_ERROR,
                static_cast<unsigned>(status)).c_str(), LoadStringRes(IDS_ERROR_TITLE).c_str(), MB_ICONWARNING);
        }
    } catch (...) {}
    return 0;
}

} // namespace

#ifdef FIREWALLX_TEST_SOCKS
void AppRulesEditor::SetWintunSignatureTestPath(const std::wstring& path) {
    wintunSignatureTestPath = path;
}
#endif

#ifdef FIREWALLX_TEST_VERDICTS
void AppRulesEditor::SetInterfaceBindingTestHandler(void (*handler)(const std::wstring&)) {
    bindingTestHandler = handler;
}
#endif

bool AppRulesEditor::EditTemplate(HWND owner, HINSTANCE inst, RulePresets::TemplateDocument& document) {
    Editor dialog;
    dialog.templateMode = true;
    const auto host = document.settings.find(L"host");
    const std::wstring type = host == document.settings.end() ? L"app" : host->second;
    dialog.serviceTemplate = type == L"service" || type == L"app_service" || type == L"system_service_group";
    dialog.postapp = type == L"postapp_pid_zero";
    dialog.appName = RulePresets::TemplateText(document, document.settings.at(L"id"));
    for (const auto& item : document.rules) {
        Rule rule = item.rule;
        rule.appName = dialog.appName;
        dialog.nextTemplateId = std::max(dialog.nextTemplateId, rule.id + 1);
        dialog.templateRules[rule.id] = {item.bindServices, rule.id};
        dialog.rules.push_back(std::move(rule));
    }
    if (!dialog.Run(owner, inst, LoadStringRes(IDS_TEMPLATE_RULES), 640, 616)) return false;
    std::vector<RulePresets::TemplateRule> result;
    for (auto& rule : dialog.rules) {
        const auto state = dialog.templateRules[rule.id];
        const auto original = std::find_if(document.rules.begin(), document.rules.end(), [&](const auto& item) {
            return item.rule.id == state.originalId;
        });
        RulePresets::TemplateRule item;
        if (original != document.rules.end()) {
            item.nameKey = original->nameKey;
            item.originalName = original->originalName;
        }
        rule.appPath.clear();
        rule.appName.clear();
        item.bindServices = state.bindServices;
        item.rule = std::move(rule);
        result.push_back(std::move(item));
    }
    document.rules = std::move(result);
    return true;
}

bool AppRulesEditor::Run(HWND owner, HINSTANCE inst, RuleStore& store,
                         const std::wstring& appPath, const std::wstring& appName,
                         bool global, bool postapp, bool interfaceGroup, DWORD pid,
                         uint64_t selectedRuleId, bool regexPath) {
    if (!global && !postapp && !interfaceGroup && appPath.empty()) {
        Ui::ShowMessage(owner, LoadStringRes(IDS_APPED_NO_PATH).c_str(),
                    LoadStringRes(IDS_RULE_EDITOR_TITLE).c_str(), MB_ICONWARNING);
        return false;
    }

    if (regexPath && !RuleStore::CompileAppRegex(appPath)) {
        Ui::ShowMessage(owner, LoadStringRes(IDS_APP_REGEX_ERROR).c_str(),
                        LoadStringRes(IDS_ERROR_TITLE).c_str(), MB_ICONERROR);
        return false;
    }

    Editor d;
    d.store = &store;
    d.global  = global;
    d.postapp = postapp;
    d.interfaceGroup = interfaceGroup;
    d.regexPath = regexPath;
    d.selectedRuleId = selectedRuleId;
    d.appPath = (global || postapp) ? std::wstring() : appPath;
    d.inheritanceAvailable = !global && !postapp && !interfaceGroup && !regexPath &&
                             RuleStore::CanSetInheritance(appPath, pid);
    if (d.inheritanceAvailable) d.inheritance = store.GetInheritance(appPath);
    d.preferredInterfaceAvailable = !global && !postapp && !interfaceGroup && !regexPath;
    if (d.preferredInterfaceAvailable) {
        d.socks = store.GetSocksProxy(appPath);
        d.preferredInterface = store.GetPreferredInterface(appPath);
        d.blockOtherInterfaces = store.GetBlockOtherInterfaces(appPath);
    }
    if (interfaceGroup) {
        d.appName = appPath;
        if (!appPath.empty()) {
            d.interfaceBindingAvailable = true;
            const auto key = ndis_binding::InterfacePreferenceKey(appPath);
            d.excludeTransit = Settings::GetBool(key.c_str(), false);
            d.originalExcludeTransit = d.excludeTransit;
            const std::wstring reverseKey = Settings::Key::kNdisReverseTrafficPrefix + appPath;
            d.reverseTraffic = Settings::GetBool(reverseKey.c_str(), false);
            d.originalReverseTraffic = d.reverseTraffic;
        }
    } else if (global)
        d.appName = LoadStringRes(IDS_APPED_ALL_PROCESSES);
    else if (postapp)
        d.appName = LoadStringRes(IDS_RULE_POSTAPP_APP);
    else
        d.appName = regexPath ? appPath : appName.empty() ? PathBaseUpper(appPath) : appName;

    if (interfaceGroup)
        d.rules = store.InterfaceRules(appPath);
    else if (global)
        d.rules = store.Globals();
    else if (postapp)
        d.rules = store.PostApps();
    else
        d.rules = store.ForApp(appPath, regexPath);

    UINT titleStrId = global ? IDS_APPED_GLOBAL_RULES :
                      postapp ? IDS_APPED_POSTAPP_RULES :
                      IDS_RULE_EDITOR_TITLE;

    if (!d.Run(owner, inst, LoadStringRes(titleStrId), 640,
               616 + (d.inheritanceAvailable ? 80 : 0) + (d.preferredInterfaceAvailable ? 206 : 0) +
               (d.interfaceGroup ? 68 : 0)))
        return false;

    RuleScope scope = interfaceGroup ? RuleScope::Interface :
                      global ? RuleScope::Global :
                      postapp ? RuleScope::PostApp :
                      regexPath ? RuleScope::AppRegex : RuleScope::App;
    store.Replace(scope, d.appPath, d.appName, std::move(d.rules));
    if (d.inheritanceAvailable) store.SetInheritance(d.appPath, d.inheritance);
    if (d.preferredInterfaceAvailable && !d.socks.enabled)
        store.SetPreferredInterface(d.appPath, d.preferredInterface, d.blockOtherInterfaces);
    if (d.interfaceBindingAvailable && d.reverseTraffic != d.originalReverseTraffic) {
        const std::wstring key = Settings::Key::kNdisReverseTrafficPrefix + d.appPath;
        if (!Settings::SetBool(key.c_str(), d.reverseTraffic)) {
            Ui::ShowMessage(owner, LoadStringResFmt(IDS_INTERFACE_EXCLUDE_SAVE_ERROR,
                Settings::lastError().c_str()).c_str(), LoadStringRes(IDS_ERROR_TITLE).c_str(), MB_ICONERROR);
        } else {
            auto& watcher = net::SharedNetworkInterfaces();
            if (!watcher.SetReverseNdisTraffic(d.appPath, d.reverseTraffic)) watcher.RequestRefresh();
        }
    }
    if (d.interfaceBindingAvailable && d.excludeTransit != d.originalExcludeTransit) {
        const auto key = ndis_binding::InterfacePreferenceKey(d.appPath);
        if (!Settings::SetBool(key.c_str(), d.excludeTransit)) {
            Ui::ShowMessage(owner, LoadStringResFmt(IDS_INTERFACE_EXCLUDE_SAVE_ERROR,
                Settings::lastError().c_str()).c_str(), LoadStringRes(IDS_ERROR_TITLE).c_str(), MB_ICONERROR);
        } else {
#ifdef FIREWALLX_TEST_VERDICTS
            if (bindingTestHandler) {
                bindingTestHandler(d.appPath);
                return true;
            }
#endif
            auto update = std::make_unique<BindingUpdate>();
            update->name = d.appPath;
            // NetCfg может надолго задержаться: оконный поток его не ожидает.
            HANDLE thread = CreateThread(nullptr, 0, ApplyBindingUpdate, update.get(), 0, nullptr);
            if (thread) {
                update.release();
                CloseHandle(thread);
            } else {
                const HRESULT status = HRESULT_FROM_WIN32(GetLastError());
                Ui::ShowMessage(owner, LoadStringResFmt(IDS_INTERFACE_EXCLUDE_APPLY_ERROR,
                    static_cast<unsigned>(status)).c_str(), LoadStringRes(IDS_ERROR_TITLE).c_str(), MB_ICONWARNING);
            }
        }
    }
    return true;
}