#pragma once
#include "AskQueue.h"

namespace RulePresets {

struct Choice {
    std::wstring id;
    bool autoWithoutSignature = false;
    std::wstring title;
    std::vector<Rule> rules;
};

// Полная загрузка INI до запуска транспорта и при смене языка интерфейса.
// Сохраняются только нужные строки выбранного языка; ошибка не меняет каталог.
// Пустой путь означает templates и user_templates рядом с EXE.
// Отсутствующие папки дают пустой каталог.
// При ошибке errorFile содержит путь INI либо папки, которую не удалось прочитать.
DWORD Load(const std::wstring& directory = {}, std::wstring* errorFile = nullptr);
std::wstring LocalizedText(std::wstring_view key);
std::wstring LocalizedFormat(std::wstring_view key, std::initializer_list<std::wstring_view> arguments);
bool CanAutoWithoutSignature(const AskRequest& request);

// Только предустановки, подходящие приложению, службе или PID 0 и самому соединению.
// «Другие...» добавляет окно запроса, а не каталог сетевых правил.
std::vector<Choice> Suggest(const AskRequest& request);

// Проверяет строгое включение по портам при совпадении остальных условий.
// Используется только для выбора более полной предустановки при равном числе правил.
bool StrictlyCovers(const std::vector<Rule>& wider, const std::vector<Rule>& narrower);

// Добавляет недостающие правила приложений и PostApp одной операцией. Имена, порядок
// и выключенные условия не участвуют в поиске дубликатов. Включённый шаблон
// включает найденное выключенное правило; Enabled=0 сохраняется у новых правил.
size_t Apply(RuleStore& store, const AskRequest& request,
             const std::vector<Rule>& rules, bool requireSave = false);

// Применяет выбранные в Ask условия к актуальному источнику правил, даже если
// за время показа окна изменился эффективный предок приложения.
size_t ApplySelected(RuleStore& store, const AskRequest& request, std::vector<Rule> rules,
                     bool requireSave = false);

// Полные шаблоны для обнаруженных файлов и проверенных установленных служб.
// Условия конкретного соединения и резервное правило для всего svchost не используются.
enum class SearchRoot {
    ProgramFiles, CommonProgramFiles, LocalAppData, RoamingAppData, ProgramData, Windows,
    UserProfile, Public, Desktop, Documents, Downloads, DriveRoot
};
// Биты 0..25 задают диски A:..Z:, дополнительные биты разрешаются при сканировании.
enum SearchDrive : uint32_t { SearchSystemDrive = 1u << 26, SearchFixedDrives = 1u << 27 };
struct SearchLocation {
    SearchRoot root;
    std::wstring pattern;
    uint32_t drives = SearchSystemDrive;
};
std::vector<SearchLocation> SearchLocations();
std::vector<std::wstring> Executables();
bool ExcludedFromGeneration(std::wstring_view path);
bool MayUseService(std::wstring_view executable, std::wstring_view service);
bool RequiresSignature(std::wstring_view executable);
bool CanGenerateWithoutSignature(std::wstring_view executable);
struct VerifiedService {
    ServiceEntry entry;
    bool dllTrusted = false;
};
// signatureTrusted=false разрешает только шаблоны с AutoWithoutSignature=1.
// RequireServiceDll проверяется отдельно для каждого шаблона и службы.
std::vector<Rule> Generate(const std::wstring& path, const std::vector<VerifiedService>& services,
                           bool signatureTrusted = true);
// Системные шаблоны без исполняемого файла.
std::vector<Rule> GenerateSystem();

// Добавляет только отсутствующие правила, не меняя выключенные пользователем.
size_t ApplyGenerated(RuleStore& store, std::vector<Rule> rules);

} // namespace RulePresets
