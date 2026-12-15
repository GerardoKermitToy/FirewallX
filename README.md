# Interactive Firewall

**English** | [Русский](README.ru.md)

![Windows 11 Enterprise 26H2 x64](https://img.shields.io/badge/Windows_11_Enterprise_26H2-x64-0078D4)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C)
[![License: FirewallX Attribution](https://img.shields.io/badge/License-FirewallX_Attribution-blue)](LICENSE)

**A personal firewall for Windows 11 Enterprise 26H2+**

Interactive Firewall displays application network connections and lets you
allow or block them with rules. It supports IPv4/IPv6, interactive prompts,
domain and IP blacklists, and filtering by country and autonomous system.
An optional driver filters transit traffic, including on compatible Hyper-V,
WSL, and Windows Sandbox adapters.

[Features](#features) · [Screenshots](#screenshots) ·
[Firewall modes](#firewall-modes) · [Drivers](#drivers) ·
[Requirements and running](#requirements-and-running) ·
[Building from source](#building-from-source) · [License](#license)

## Features

### Network monitoring

- Real-time connections grouped by process: addresses, ports, protocol,
  direction, PID, data transferred, and transfer rates.
- Domain names from DNS, mDNS, LLMNR, HTTP, TLS, and QUIC; country flags, ASNs,
  and organisation names from local GeoIP databases.
- Allow/block reasons and the matching rule.
- Search, sorting, idle connections, and copying rows (`Ctrl+C`).
- Terminate processes and interrupt IPv4 TCP connections or active IPv4/IPv6 UDP
  flows. IPv6 TCP and listening sockets are not supported; interrupting a
  connection does not prevent the application from reconnecting.

### Access rules

- Application rules, global rules, interface rules, and post-application rules.
- Actions: allow, block, and block without notification.
- Conditions for direction, protocol, addresses and subnets, ports, ICMP types,
  Windows services, interfaces, country, and ASN. WFP flags are available for host traffic.
- Dynamic address groups: DNS servers, gateways, local and public networks,
  the computer's addresses, broadcast, and multicast, with IPv4 and IPv6 variants.
- Child-process inheritance, preset rule sets, and rules for installed signed
  programs through **Rules → Generate rules from templates**.
- Edit, copy, reprioritise, and clean up outdated rules. Double-click a connection
  to open its matching rule; drag an `.exe` onto the main window to open its rules.

For host traffic, the order is: IP blacklist → interface rules → global rules →
application rules with exact paths → application rules with regex paths →
post-application rules. If nothing matches, the selected firewall mode applies.

In the rule list, click **std::wregex...** to enter an application path as a regular
expression. Matching covers the full path and is case-insensitive (ECMAScript),
for example `C:\\Apps\\.*\.exe`. Write directory separators as `\\` and a filename
wildcard as `.*`. Unknown letter escapes (such as `\P`) are rejected even if the
library treats them as ordinary letters. Invalid or empty expressions display an
error; no rules are created.

Application rules can select a preferred interface for new TCP/UDP connections
and restrict other interfaces. If the selected interface is unavailable or cannot
be applied, the application's activity is blocked. The setting applies to the
EXE path and can change Windows routing.

The application rule editor supports transparent SOCKS5 proxying for TCP/UDP,
with IPv6 and authentication. Place `wintun-socksw.exe` and its dependencies next
to `FirewallX.exe`, enter the proxy address (`IP:port` or `hostname:port`;
for IPv6, use `[IPv6]:port`), and enable proxying. Saved settings also work
in service mode.

The `wintun-socksw.exe` used by FirewallX can be built from the
[WintunSocks repository](https://github.com/GerardoKermitToy/WintunSocks).

Switching takes effect immediately; **Cancel** restores the original proxy and
preferred-interface settings. Disable proxying before changing its settings.
**The password is displayed in plain text and stored in the database without encryption.**

### Learning and automatic rule creation

In learning mode, allow or block activity once, save a rule, or choose a preset.
If the connection's owner cannot be identified unambiguously, unknown activity
is blocked without a prompt.

**Automatic rule creation** is disabled by default. When enabled, the program
applies a matching preset to a file with a trusted digital signature. This works
only in learning mode, including when the service runs without the graphical
interface. If automatic creation is unsuccessful, the interface asks for a decision;
the standalone service blocks the activity instead. Automatically created rules are
saved to the database. A trusted signature does not guarantee that a program is safe.

### Rule templates

Two folders next to `FirewallX.exe` hold rule templates: `templates` for the shipped
templates and `user_templates` for new templates, copies, and templates created
from application rules. The editor creates `user_templates` when first saving.
Both folders are loaded before connecting to the service or starting the drivers.
Open **Rules → Template editor** to edit or delete templates from either folder;
changes immediately update the current process's catalog without changing saved
application rules. Each template contains its rule conditions, generation settings,
and its own translations. After editing files externally, restart the application
or service. Only the needed strings in the selected language remain in memory.
Changing the UI language rereads the templates; missing translations use English
or the first available local translation. Rules already saved are unchanged.
See the [template format reference](templates/README.md).

### Address import

In the rule address picker, select IPv4 entry mode and choose **Load from file**.
IPv4/IPv6 addresses, CIDR subnets, address/netmask pairs, and ranges are supported.
The first valid expression on each line is used, and addresses are merged into
a minimal set of subnets. Import adds to the rule's list; later changes to the
source file are not monitored.

### GeoIP

Local databases `geoip/geoipv4.bin` and `geoip/geoipv6.bin` next to `FirewallX.exe`
provide country and ASN display and rule conditions. Without the corresponding
database, a GeoIP condition matches no addresses and is marked in red.
Restart the application and service after replacing databases.

The bundled `geoip_converter.exe` is built with the application and converts
GeoIP Legacy `.dat` files to `.bin`; `.mmdb` is not supported.
See the [GeoIP instructions](geoip/README.md) for database setup and converter options.

### Blacklists

Two independent lists are available in the settings, both disabled by default:

| List | File next to `FirewallX.exe` | Format |
| --- | --- | --- |
| Domains | `blacklist.txt` | One domain per line. `example.com` matches that name; `*.example.com` matches subdomains at any depth, but not the domain itself. IDNs and comments starting with `#` are supported. |
| IP | `blacklist_ip.txt` | One IPv4/IPv6 address, subnet, or range per line. Checks the remote address in both directions before ordinary rules. Lines without a valid address are skipped. |

The domain list checks HTTP `Host` (TCP 80/8080), TLS SNI (TCP 443/8443), and
QUIC SNI (UDP 443). It does not block DNS queries and cannot check a domain name
that is hidden or unavailable.

Both lists work in the application and service, for traffic from either driver.
The editor supports UTF-8 with or without a BOM and UTF-16 with a BOM. Apply edits
with **Save**; after editing externally, use **Reload file** or an update notification.
Files are not monitored automatically.

A background updater can replace both files, then open the global event
`Global\FirewallX.BlacklistUpdated.v1` with `EVENT_MODIFY_STATE` and call `SetEvent`.
Standard users can signal it without elevation. FirewallX reloads and applies the
enabled lists; read errors preserve the previous index. The connected graphical
process handles notifications; the service resumes after it disconnects. The event
resets automatically, so the updater must not call `ResetEvent`.

### Interface and background operation

- System tray and automatic startup. Closing the window minimises to the tray;
  **Exit** quits the program. `--start-in-tray` starts without the main window.
- Optional Windows service for filtering without the graphical interface.
- Modern and classic styles, fonts, columns, and scaling.
- **34 interface language variants**, selected under **View → Language**.
- Settings for WFP, Windows Firewall, UDP direction detection, and DLL injection
  protection. Some settings change Windows configuration or require a restart.
- **Help → Debug**: diagnostic counters, driver memory usage, and WFP logs.

## Screenshots

The screenshots show the English interface.

### Permission request

![Connection permission request](docs/img1.png)

### Connection monitoring

![Connections grouped by process, domains, and traffic statistics](docs/img2.png)

### Application rules

![Application rules, preferred interface, and inheritance](docs/img3.png)

### Rule editor

![Rule conditions](docs/img4.png)

### WSL traffic

![WSL connection monitoring](docs/img5.png)

## Firewall modes

Select a mode from the **Firewall policy** menu.

| Mode | Behaviour |
| --- | --- |
| **Block all** | Blocks connections regardless of rules, except traffic within this computer. |
| **Block mode** | Allows only what rules explicitly permit. |
| **Learning mode** | Applies rules and asks for a decision on new activity. Selected by default. |
| **Allow mode** | Allows connections unless prohibited by rules. |
| **Allow all** | Allows connections regardless of rules. |

Blacklists and preferred-interface restrictions remain active in every mode,
including **Allow all**. Learning mode automatically permits certain service
ICMP/ICMPv6 messages. In this mode, the service without a connected GUI blocks
other activity without a matching rule.

## Drivers

| Driver | Purpose | Setup |
| --- | --- | --- |
| [Modified Portmaster Windows Kernel Extension](https://github.com/GerardoKermitToy/windows_kext_mod) | Main WFP filtering and application traffic accounting. | `portmaster-kext.sys` next to `FirewallX.exe`; loading is managed by the program. |
| [FirewallXNdisFilter](https://github.com/GerardoKermitToy/FirewallXNdisFilter) | Optional transit traffic filtering. | Install the complete driver package separately. |

A compatible modified Portmaster build is required; the original driver is not
a substitute. Drivers are built and signed separately from the application.

> [!IMPORTANT]
> The drivers do not have a Microsoft digital signature, but can run
> **with Secure Boot enabled** after preparing the system as described in the
> [Portmaster instructions](https://github.com/GerardoKermitToy/windows_kext_mod).
> Use an isolated virtual machine for experiments.

### Hyper-V, WSL, and transit traffic

FirewallXNdisFilter works on compatible physical and virtual Ethernet adapters.
WireGuard/Wintun is not supported; guest applications are not identified, and
visibility into traffic between virtual machines is not guaranteed.

Transit traffic uses interface rules, the selected mode, and blacklists, but not
global, host application, or post-application rules. The interface editor can disable
transit filtering or reverse direction and swap local/remote addresses and ports.
Disabling the filter on one adapter does not bypass another; a packet can be
counted more than once.

> [!WARNING]
> FirewallXNdisFilter is experimental. Without a connected controller, it blocks
> transit IP traffic subject to filtering by default. Local host addresses,
> multicast, broadcast, and some DHCP replies bypass this filtering; it may also
> be temporarily unavailable during address updates. Exiting the program does
> not remove the driver. Read [its documentation](https://github.com/GerardoKermitToy/FirewallXNdisFilter)
> before installation.

## Requirements and running

- **Windows 11 Enterprise 26H2, x64**, a processor with **SSE 4.2**.
- Administrator privileges and a compatible main driver.
- [Microsoft Visual C++ Redistributable x64](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist)
  if the MSVC runtime is not already installed.

1. Build the program and place `portmaster-kext.sys` next to `FirewallX.exe`.
2. Run `FirewallX.exe` **as administrator**.
3. Select **Learning mode** for initial setup.
4. For operation without the GUI, use **Service → Install service**, then
   **Service → Start service**. Installation enables automatic service startup with Windows.

For backups, keep `settings.db`, any `blacklist.txt` and `blacklist_ip.txt` files
you use, and the databases in the `geoip` folder next to the EXE.
System-wide Windows settings, including automatic startup and routing, are not
transferred by copying these files.

## Building from source

Requires **Visual Studio 2026 / Build Tools** with **Desktop development with C++**,
the Windows SDK, and **CMake 4.2+** in `PATH`.

In PowerShell, run [build.bat](build.bat) from the repository root:

```powershell
.\build.bat
```

Or build manually:

```powershell
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
```

```powershell
cmake --build build --config Release --parallel
```

Output: `build/Release/FirewallX.exe` and
`build/Release/geoip/geoip_converter.exe`. Drivers and GeoIP databases are not
automatically installed or downloaded.

## Author and copyright

Author: ~~Claude Opus 5.5~~  [skrudjmdk](https://forum.ru-board.com/profile.cgi?action=show&member=skrudjmdk).

Copyright © 2026 skrudjmdk.

## License

[FirewallX Attribution License 1.0](LICENSE) is a custom licence, not GPLv3.
Commercial and closed-source projects are permitted subject to all its terms,
including mandatory graphical attribution of the author and the FirewallX
repository. It also requires recognising authors who prove possession of the
certificate's private key and granting them a perpetual licence to developments
within projects using FirewallX. See `LICENSE` for the full terms and warranty
disclaimer; the English text prevails in case of discrepancies.

Files in `flags/` are excluded from this licence. The Portmaster and
FirewallXNdisFilter drivers are distributed separately under GPLv3;
third-party component licences remain in effect.
