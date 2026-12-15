# Rule templates

[Документация на русском](README.ru.md)

Each `.ini` file is a self-contained rule template: it includes conditions,
application discovery and generation settings, and **its own translations**.
There is no shared translation file. Two directories next to `FirewallX.exe` are
used, independently of the working directory:

- `templates` contains the shipped templates. They can be edited and deleted.
  The build copies this directory next to the executable.
- `user_templates` contains new templates, copies, and templates created from
  application rules. The editor creates this directory when first saving a template.

All INI files from both directories are loaded into one catalog before connecting
to the service or starting a driver. Identical filenames in different directories
are independent templates; neither replaces the other. Templates already stored
in `templates` remain usable without moving them.
Saving in the built-in editor immediately updates the current process's catalog.
After editing files externally, restart the application or service. Changing the UI
language also reloads the templates. Existing saved rules are not changed.

## Built-in editor

Open **Rules → Template editor**. Find a template by title, INI filename or EXE name,
create a new template, edit an existing one, or make a copy. New templates and
copies are saved in `user_templates` without overwriting the original. Editing an
existing template saves it in its original directory. The file column includes
the folder name; the field below the list shows the selected file's full path.

Select a template and choose **Delete** or press **Delete** in the list. Confirm
the full filename to remove it from disk and immediately update the catalog.
Both shipped and user templates can be deleted, including a malformed INI file.
The remaining catalog is validated before deletion; an error leaves the file and
active catalog unchanged. Already saved application rules are not removed.

The template window provides:

- the title in the current language, EXE filenames and the INI filename;
- a switch to include the template in automatic generation;
- **Template rules** — the usual rule editor with conditions, actions, enabled
  state, copying and reordering;
- **Find applications** — drive and folder selection. Enter one relative path or
  wildcard pattern per line for each folder; an empty list disables that folder;
- **Translations** — language selection and editing of this INI's strings,
  including name formats;
- **Advanced** — owner type, suggestion order, services, generation exclusions,
  EXE signature requirements, DLL verification and name-format keys.

For a service template, each rule's editor can use the services selected by the
parent template or the rule's own service list. Special shipped template types are
preserved. Global rules and interface rule groups are not converted into
application templates.

### Creating a template from application rules

Open the application's rule editor and choose **Create template…**. The current
rule list is copied into a new document, including changes not yet saved to the
rule database. Remove unwanted rules or edit their conditions before saving the
template. The source application's rules are not changed, including on cancellation.

Actions, custom names and automatic naming, enabled state, ordering, every
condition value and its enabled flag are preserved. Exported custom names are used
verbatim, without a template-title prefix. An enabled service condition selects
`app_service` and the source service names (or `*` for any service), so generation
can discover and verify the services and their DLLs. Database IDs, the owner's
full path, inheritance, preferred-interface settings and SOCKS proxy settings are
not individual rule properties and are not copied. An interface condition inside
a rule is preserved.

EXE names are taken from the application. Discovery uses the most specific matching
Windows known folder, including `CommonProgramFiles`, `Windows`, and `Public`, and
respects the actual locations of redirected user folders. `ProgramFiles`,
`CommonProgramFiles`, and `ProgramData` are also recognized on another drive.
Otherwise, the exact path relative to the drive root is used. Short 8.3 names are
expanded, separators and `.`/`..` components are normalized, and the source drive
letter is explicitly selected. These settings can be edited. Signature verification
is on by default; **Advanced → Allow automatic creation without an EXE signature** disables
that requirement for this template in generation and automatic connection rules.
The editor neither starts generation nor applies the template to existing rules.
User-entered names in a new template are saved in the current language; additional
translations can be added separately.

### Saving and cancellation

Files are written only when **Save** is selected. The entire catalog, including
other INI files, is validated first. Failure replaces neither the original file
nor the active catalog. Writes use a temporary file, and source files changed
outside the editor are not overwritten. A new document never replaces an existing
file with the same name. Discarding unsaved changes requires confirmation.

The editor preserves all language sections, including languages not listed in the
UI, special settings, and the original encoding and BOM. Saving normalizes INI
formatting and key order; comments are not preserved. Successful saves immediately
update the current process's catalog. A separately running service reloads its own
templates on its next startup.


## File format

Supported encodings are UTF-8 with or without a BOM, and UTF-16 LE/BE with a BOM.
Section and key names are case-insensitive. Leading and trailing whitespace is
trimmed from keys and values. Values after `=` are literal text without quoting
or escaping. A line starting with `;` or `#` is a comment; inside a value, `;` can
be a list separator.

Unknown settings, duplicate sections or keys, invalid conditions, and missing
required translations are file errors. A partial catalog is never applied: the
previous catalog is retained, and transport startup does not proceed. The error
message includes the INI or inaccessible directory path and the system error.
There are no built-in fallback templates if the directory is missing or empty.

## `[Template]`

| Key | Value |
| --- | --- |
| `Id` | Template title key in this file's language sections. Variants of the same set may reuse it. |
| `Order` | Optional suggestion order: lower numbers come first. Automatic creation selects the first matching template allowing an unsigned EXE; if none does, it verifies the signature and uses the first match. Unspecified values follow explicitly ordered templates; equal values are ordered by filename. This is not a rule priority. |
| `Host` | Owner type listed below. |
| `Executables` | Case-insensitive EXE filenames separated by `;`, without paths, quotes, wildcards or empty elements. Not needed for `postapp_pid_zero`. |
| `Services` | SCM service names or `*` patterns separated by `;`. Required for `service`, `app_service`, and `system_service_group`; otherwise omitted. This selects the template owner, not an individual rule's service list. |
| `Rules` | Number of sections `[Rule.1]` … `[Rule.N]`, from 1 to 4096. |
| `RequireServiceDll` | Defaults to `0`. Set to `1` to require a service DLL for signature verification during generation, even if SCM reports a separate process. Valid only for service owner types. |
| `Generate` | `1` includes the template in generation; `0` offers it only for matching connections. Defaults to `1`. |
| `AutoWithoutSignature` | Defaults to `0`: a trusted EXE signature is required for automatic creation and generation. `1` permits this template without EXE signature verification; other templates for the same filename still require their own checks. Also enables the existing fileless `postapp_pid_zero` automatic rules. |
| `ExcludeFromGeneration` | Optional EXE names separated by `;`, excluded from generation but still eligible for interactive suggestions. |
| `NameFormat` | Optional ordinary rule-name format key: two `%s` placeholders for the template title and rule caption. An omitted or empty key uses the caption verbatim. Not used if all rules use `AutoName=1`. |
| `ServiceNameFormat` | Optional rule-name format key for `service` and `app_service`: three `%s` placeholders for the template title, service name, and rule caption. An omitted or empty key uses the caption verbatim. Not used if all rules use `AutoName=1`. |
| `ServiceTitleFormat` | Suggestion-title format key for `service` and `app_service`: two `%s` placeholders for the template title and service name. |

`Host` values:

- `app`: an ordinary application.
- `service`: a service whose executable is in the system directory.
- `app_service`: an application service.
- `system_service_group`: an explicit service group in a system executable.
- `service_fallback`: a fallback set for a system service executable when no
  single hosted service is established; not used for generation.
- `kernel`: the actual Windows kernel image only.
- `postapp_pid_zero`: the existing special post-application template for host
  traffic with PID 0 and no executable path.

Service selection uses the verified original process and its hosted services,
not guesses based on ports. `system_service_group` does not select processes
hosting services outside the configured list.

## `[Rule.N]`: application rule settings

All application rule properties are configurable. The target application comes
from the template and discovered EXE or the current request: the executable path,
application display name, and saved rule ID are not set in `[Rule.N]`. The
existing `Host` determines the scope; there are no `Scope`, `AppPath`, or `PidZero`
keys. `Interface` below is an application rule condition, not a separate rule group.

| Key | Value |
| --- | --- |
| `Name` | Rule caption key in this file's translations. Required with `AutoName=0`. |
| `AutoName` | `0` uses the template caption and format, the default. `1` builds the name from the rule conditions; neither `Name` nor a rule-name format is required. |
| `Enabled` | `1` enables the rule, the default. `0` creates a disabled rule that does not participate in connection matching. |
| `Priority` | Optional integer `0..2147483647`, default `0`. Lower values put rules earlier in the new batch; ties retain section order. |
| `Protocol` | Required IP protocol number `0..255`, a standard name (`tcp`, `udp`, `icmp`, …), or `any`. |
| `Direction` | Required direction: `out`, `in`, or `any`. |
| `Action` | Required action: `allow`, `block` (block with notification), or `drop` (block without notification). |
| `RemotePorts`, `LocalPorts` | Comma-separated ports and ranges, such as `80,443,5000-5010`. Empty means unrestricted. |
| `RemoteAddresses`, `LocalAddresses` | IPv4/IPv6 addresses, CIDRs, address macros (`@DNS_SERVERS`, `@LOCAL_NETWORK`, …), and GeoIP tokens separated by `;`. |
| `IcmpTypes` | Comma-separated types or type:code pairs, such as `8,3:1`. The condition applies only to ICMP/ICMPv6. |
| `Services` | SCM service names or `*` patterns separated by `;`, such as `Dnscache;WpnUserService_*`. Case-insensitive duplicates are removed. An omitted key differs from an explicitly empty list, as explained below. |
| `Interface` | Exact network interface display name. Empty means no interface condition. |
| `ConditionFlags` | Decimal WFP flag mask `0..4294967295`. All specified bits are required. Defaults to `0`. |
| `Conditions` | Optional decimal mask of enabled conditions from the table below. Keeps stored condition values while disabling them, as in the rule editor. |

Empty address, port, and ICMP type lists impose no restriction. A nonempty port
or ICMP type list consisting only of commas is invalid. Enabled port conditions
require a fixed protocol with ports; enabled ICMP type conditions require fixed
ICMP/ICMPv6. Incompatible enabled conditions are rejected, not silently removed.

### Per-rule services

- When `Services` is omitted, ordinary application templates have no service
  condition. Service templates retain their existing binding to the selected
  service or service group.
- `Services=Dnscache;WpnUserService_*` sets this individual rule's service list
  and replaces the default binding. It does not change `[Template].Services`
  owner selection.
- Explicit `Services=` enables the “any process hosting a service” condition;
  it does not match every process. To disable it, omit its bit from `Conditions`.

With the condition enabled, every service hosted by the original process must
be covered by the rule's list. Service names cannot contain either slash and
must be at most 255 characters. Empty list elements, including a trailing `;`,
are rejected.

### `Conditions` mask

Without `Conditions`, conditions are inferred from the supplied values: a fixed
protocol, direction, nonempty lists, interface name, and nonzero WFP mask.
Service conditions follow the rules above. An explicit mask replaces this
inference without discarding stored values.

| Bit | Condition |
| --- | --- |
| `1` | Direction |
| `2` | Remote addresses |
| `4` | Remote ports |
| `8` | Local addresses |
| `16` | Local ports |
| `32` | ICMP types |
| `64` | Protocol |
| `128` | Services |
| `512` | Interface |
| `1024` | WFP flags |

Add the desired bits. For example, `Conditions=69` enables protocol, direction,
and remote ports (`64 + 1 + 4`); `Conditions=0` disables all application conditions
without erasing their values. Unknown bits are rejected. Bit `256` belongs only
to the existing special PID 0 templates and is invalid for application rules.
Direction cannot be enabled with `Direction=any`, protocol with `Protocol=any`,
or interface without a name.

### Ordering and repeated application

New rules are appended after existing application rules without reordering them.
`Priority` orders the new batch; saved positions are renumbered consecutively.
A disabled INI rule remains disabled. Repeated generation leaves existing rules,
including disabled ones, unchanged. Applying a selected template can re-enable
an existing disabled duplicate if the template rule is enabled; a disabled
template never disables an existing rule.

## Application rule example

```ini
[Template]
Id=example
Host=app
Executables=example.exe
Rules=2
NameFormat=rule_name

[Rule.1]
Name=https
AutoName=0
Enabled=1
Priority=0
Protocol=tcp
Direction=out
Action=allow
RemotePorts=443
Conditions=69

[Rule.2]
AutoName=1
Enabled=0
Priority=10
Protocol=udp
Direction=out
Action=block
RemotePorts=53
RemoteAddresses=@DNS_SERVERS
Services=Dnscache;WpnUserService_*
Interface=Ethernet
ConditionFlags=17

[Strings.0409]
example=Example application
https=HTTPS only
rule_name=%s — %s

[Strings.0419]
example=Пример приложения
https=Только HTTPS
rule_name=%s — %s
```

The second rule is saved disabled, with an automatically generated name and all
specified restrictions. Service and interface names are actual system names,
not translation keys.

## `[Discovery]`: optional section

All search keys below contain root-relative EXE paths separated by `;`. Path
components support `*` and `?` wildcards. Only the specified components are
expanded: there is no recursive whole-drive search, and `**` is not recursive.

| Key | Search root |
| --- | --- |
| `ProgramFiles` | Normal and x86 application directories. |
| `CommonProgramFiles` | Normal and x86 common application files directories. |
| `LocalAppData` | The current account's local application data directory. |
| `RoamingAppData` | The current account's roaming application data directory. |
| `ProgramData` | Shared application data. |
| `Windows` | The actual Windows installation directory. |
| `UserProfile` | The current account's profile directory. |
| `Public` | The shared public profile directory. |
| `Desktop` | The current account's actual Desktop directory. |
| `Documents` | The current account's actual Documents directory. |
| `Downloads` | The current account's actual Downloads directory. |
| `DriveRoot` | The root of each selected drive; for example, `Apps\Vendor\app.exe`. |
| `Drives` | Optional drive selection for this INI's Discovery paths; see below. |

Known folders are resolved for the account running the generator. A service
account's profile is not the interactive user's profile.

### Selecting drives

- Omitted `Drives` or `Drives=system`: only the drive containing Windows, as before.
- `Drives=fixed`: all currently available fixed local drives.
- `Drives=C:;D:`: explicitly selected drive letters, case-insensitive. A letter
  can also select a removable drive. Missing drives are skipped.
- Values can be combined, for example `Drives=system;D:` or `Drives=fixed;E:`.
  Duplicate selections are removed. An explicitly empty `Drives` is invalid.

Network and optical drives are not searched, even when explicitly selected.
Drive availability is captured once per generation; nothing is polled in the
background. These settings affect only `[Discovery]`, not App Paths or SCM.

For drives selected by letter or `fixed`, `ProgramFiles`, `CommonProgramFiles`,
and `ProgramData` also check the same root-relative installation paths on those
drives. For example, a normal root of
`C:\Program Files` and `Drives=C:;D:` gives both `C:\Program Files` and
`D:\Program Files`. All other known folders retain their actual locations:
selecting `D:` allows a Downloads folder moved there, but does not invent a
second Windows installation or duplicate user profiles. `DriveRoot` supplies
custom installation and portable-program paths on any selected drive.

```ini
[Discovery]
Drives=fixed
ProgramFiles=Vendor\Product\app.exe;Vendor\Product\*\helper.exe
CommonProgramFiles=Vendor\Product\helper.exe
LocalAppData=Programs\Vendor\app.exe
UserProfile=scoop\apps\product\*\app.exe
Downloads=ProductPortable\app.exe
Desktop=ProductPortable\app.exe
DriveRoot=Apps\Vendor\app.exe;PortableApps\ProductPortable\App\Product\app.exe
```

Use `Drives=system;D:` instead to restrict these checks to the Windows drive and
`D:`. Adding `Drives` without any search paths does not enable a whole-drive scan.
Existing shipped INI files keep the `system` default until configured otherwise.

Both path separators are accepted and stored as `\`. Absolute paths, UNC paths,
parent-directory traversal (`..`), empty list elements, invalid Windows filename
characters, and components ending in a dot or space are rejected. Directory
junctions, symbolic links, mounted-volume directories, and other reparse points
are not followed by the pattern search. Inaccessible paths are skipped; the
generator does not bypass directory permissions. Duplicate patterns are searched
once, and duplicate files are verified once. Standard searches through system
directories, App Paths, and service configuration run independently. Trusted EXE
signature checks apply unless that individual template sets `AutoWithoutSignature=1`.
Only enable this for applications you trust: names and discovery paths do not
prove a file's origin. Service DLL signature checks and service-owner matching
are not disabled by this option; unavailable files are still rejected.

## `[Strings.XXXX]`

`XXXX` is a hexadecimal Windows LANGID: for example, `0409` for English, `0419`
for Russian, `0416` for Portuguese (Brazil), `0804` for Simplified Chinese, and
`0404` for Traditional Chinese. Each shipped template includes 34 languages.
Title and format keys reference **only translations in the same INI file**.
An identical key in another file cannot replace this template's text. Format
substitution supports `%s` and `%%`, not arbitrary executable printf directives.

Only used strings in the selected UI language are retained in memory. Changing
the UI language rereads the templates and replaces the entire catalog without
changing saved rules. Missing or empty translations fall back to English, then
to the first nonempty translation in the same file. Other languages and temporary
parsing tables are released after loading. Identical strings, rule definitions,
and discovery paths share storage. `AutoName=1` does not require translated
captions or rule-name formats for that rule.

Shipped template example: [001-browser_https.ini](001-browser_https.ini).
