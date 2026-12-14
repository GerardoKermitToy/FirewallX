# Шаблоны правил / Rule templates

Каждый `.ini` — самостоятельный шаблон: условия, параметры поиска программ,
генерации и **собственные переводы**. Общего файла переводов нет. Папка `templates`
должна лежать рядом с `FirewallX.exe`; путь не зависит от текущего рабочего каталога.

All `.ini` files are loaded before connecting to the service or starting either
driver. Every file is self-contained, including its translations. Restart the
application or service after editing files. Existing saved rules are unchanged.
The build copies this folder next to the executable.

Поддерживаются UTF-8 с BOM или без него и UTF-16 LE/BE с BOM. Секции и ключи
регистронезависимы. Значения после `=` — буквальный текст без кавычек и
экранирования. Комментарии начинаются с `;` или `#` в начале строки; `;` внутри
значения — разделитель списка. Неизвестные параметры, неверные условия и
отсутствующие необходимые строки считаются ошибкой файла: неполный каталог
не применяется, подключение транспорта не начинается. Если папка отсутствует
или пуста, встроенных шаблонов на замену нет.

## `[Template]`

| Ключ / Key | Значение / Value |
| --- | --- |
| `Id` | Ключ названия в языковых секциях этого же файла. Может повторяться у вариантов одного набора. / Title key in this file's language sections. |
| `Order` | Необязательный порядок предложения шаблонов, меньшее число раньше. Автосоздание выбирает первый подходящий. При отсутствии — после явно упорядоченных шаблонов. Равные значения сортируются по имени файла. Это не приоритет правил. / Optional suggestion order; automatic creation selects the first match. Not a rule priority. |
| `Host` | Тип владельца, см. ниже. / Owner type, below. |
| `Executables` | Имена EXE через `;`, регистр не важен. Для `postapp_pid_zero` пусто. / Case-insensitive executable names separated by `;`. |
| `Services` | Ключи SCM или маски с `*` через `;`. Нужны для сервисных типов, иначе пусто. / SCM service names or `*` patterns. |
| `Rules` | Число секций `[Rule.1]` … `[Rule.N]`, от 1 до 4096. / Number of rule sections. |
| `RequireServiceDll` | По умолчанию `0`; `1` требует обнаружить DLL службы для проверки её подписи при генерации, даже если SCM сообщает отдельный процесс. / Require a service DLL for signature verification during generation. |
| `Generate` | `1` — участвует в генерации; `0` — только предложения по соединениям. По умолчанию `1`. / Include in generation; defaults to `1`. |
| `AutoWithoutSignature` | По умолчанию `0`. `1` допускается только для `postapp_pid_zero`: автосоздание без файла для проверки подписи. / Explicit signature-free automatic creation for PID 0 templates only. |
| `ExcludeFromGeneration` | Необязательные имена EXE через `;`, исключаемые из генерации. Предложения в Ask сохраняются. / Optional executable exclusions for generation, not for interactive suggestions. |
| `NameFormat` | Ключ формата имени обычного правила: два `%s` — название шаблона и название правила. / Rule-name format key: title and rule caption. |
| `ServiceNameFormat` | Формат имени сервисного правила: три `%s` — шаблон, ключ службы, правило. / Service rule-name format key: title, service, rule caption. |
| `ServiceTitleFormat` | Формат названия предложения службы: два `%s` — шаблон, ключ службы. / Service suggestion format key: title and service. |

`Host`:

- `app` — обычное приложение / ordinary application.
- `service` — служба; файл должен находиться в системном каталоге / service hosted by an executable in the system directory.
- `app_service` — служба приложения / application service.
- `system_service_group` — заданная группа служб в системном EXE / explicit service group in a system executable.
- `service_fallback` — резервный набор для системного сервисного EXE, когда единственная служба не определена; не используется генерацией / fallback when no single hosted service is established; not generated.
- `kernel` — только настоящий образ ядра Windows / actual Windows kernel image only.
- `postapp_pid_zero` — правило после приложений для трафика хоста с PID 0 и без имени файла / post-application rule for host traffic with PID 0 and no executable.

Сервисные ограничения используют подтверждённый исходный процесс и состав служб,
а не догадку по порту. `system_service_group` не разрешает неуказанные службы.

## `[Rule.N]`

| Ключ / Key | Значение / Value |
| --- | --- |
| `Name` | Ключ подписи правила в переводах этого файла. / Rule caption key. |
| `Protocol` | Номер IP-протокола `0..255`, стандартное имя (`tcp`, `udp`, `icmp`, …) или `any`. / Protocol number, known name, or `any`. |
| `Direction` | `out`, `in`, `any`. |
| `Action` | `allow`, `block`, `drop`. |
| `RemotePorts`, `LocalPorts` | Порты и диапазоны через `,`, например `80,443,5000-5010`; пусто — без условия. / Comma-separated ports/ranges, empty for no restriction. |
| `RemoteAddresses`, `LocalAddresses` | IPv4/IPv6, CIDR, макроадреса (`@DNS_SERVERS`, `@LOCAL_NETWORK`, …), GeoIP-токены через `;`. / Semicolon-separated addresses, CIDRs, macro or GeoIP tokens. |
| `IcmpTypes` | Типы и пары тип:код через `,`, например `8,3:1`; только для ICMP. / ICMP types or type:code pairs. |
| `Interface` | Необязательное точное отображаемое имя интерфейса. / Optional exact interface display name. |
| `ConditionFlags` | Необязательная десятичная маска WFP `0..4294967295`. / Optional decimal WFP condition mask. |

Пустые списки не создают условий. Порты у протоколов без портов и типы ICMP у
других протоколов запрещены: загрузчик не удаляет такие ошибки молча.

## `[Discovery]` — необязательная секция / optional section

Ключи `ProgramFiles`, `LocalAppData`, `RoamingAppData`, `ProgramData`, `Windows`
содержат относительные пути поиска EXE через `;`. Поддерживаются маски `*` и `?`
в компонентах пути. `ProgramFiles` проверяется и в обычном каталоге, и в x86.
Например: `ProgramFiles=Vendor\Product\app.exe;Vendor\Product\*\helper.exe`.
Абсолютные пути и переходы `..` запрещены. Обычный поиск по системным каталогам,
App Paths и конфигурации служб выполняется независимо от этой секции. Проверка
цифровой подписи перед генерацией сохраняется.

Optional root-relative executable search patterns, separated by `;`. Wildcards
are supported. Absolute paths and parent-directory traversal are rejected.
Signature checks still apply before generating rules.

## `[Strings.XXXX]`

`XXXX` — шестнадцатеричный Windows LANGID: `0419` — русский, `0409` — English,
`0416` — Português (Brasil), `0804` — 简体中文, `0404` — 繁體中文 и т. д.
Каждый поставляемый шаблон содержит 34 языка. Ключи `Id`, `Name` и форматов
ссылаются **только на строки собственного INI**. Одинаковый ключ в другом файле
не влияет на этот шаблон. В строках формата поддерживаются `%s` и `%%`;
произвольные printf-директивы не исполняются.

В памяти хранятся только используемые строки выбранного языка. При смене языка
шаблоны перечитываются из INI и каталог целиком заменяется; уже созданные правила
не меняются. Если выбранного перевода строки нет или он пуст, берётся английский,
затем первый имеющийся непустой перевод из этого же файла. Остальные языки и временные таблицы
после чтения освобождаются. Одинаковые строки, сетевые условия и пути поиска
не хранятся повторно.

Language sections use hexadecimal Windows LANGIDs. All shipped templates
include 34 languages. String keys are local to their file. Only the selected
text for each used key is retained in memory. Changing the UI language rereads
the templates and replaces the catalog, without changing existing rules.
Missing or empty translations fall back to English, then the first nonempty local
translation. Other languages and temporary parsing data are discarded;
identical strings, network conditions and discovery paths share storage.
Format substitution supports `%s` and `%%`, not executable printf directives.

Полный пример / Complete example: [001-browser_https.ini](001-browser_https.ini).
