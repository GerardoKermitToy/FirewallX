# Converting GeoIP databases

**English** | [Русский](README.ru.md)

`geoip_converter.exe` converts local GeoIP Legacy databases into two files for FirewallX:

- `geoipv4.bin` — IPv4;
- `geoipv6.bin` — IPv6.

The source `.dat` files are not modified. Each output file combines the country,
autonomous system number (ASN), and organisation name. Fields missing from the
source are omitted. Countries from different databases are **not mixed**: one
country source is selected for each IP version.

## Source files

By default, place these files in the converter's folder:

| Data | IPv4 | IPv6 |
|---|---|---|
| Country | `GeoIP.dat` | `GeoIPv6.dat` |
| ASN | `GeoIPASNum.dat` | `GeoIPASNumv6.dat` |
| Organisation | `GeoIPOrg.dat` | `GeoIPOrgv6.dat` |

The standard files are available from
[mailfud.org/geoip-legacy](https://mailfud.org/geoip-legacy/); extract downloaded
`.gz` archives before use. Alternatively, use `dbip4.dat` for IPv4 countries or
`dbip6.dat` for IPv6 countries, both in GeoIP Legacy format. DB-IP and Mailfud
databases may have different dates and results.

## Running the converter

Open PowerShell in the converter's folder and run:

```powershell
.\geoip_converter.exe --dbip4 --dbip6
```

This command takes countries from `dbip4.dat` and `dbip6.dat`, and ASNs and
organisations from the Mailfud files. The options are independent: specify only
`--dbip4` or only `--dbip6` to replace the country source for just one IP version.
Without these options, `GeoIP.dat` and `GeoIPv6.dat` are used.

By default, the converter reads and writes files in the directory containing
its `.exe`. You can specify another directory as an argument:

```powershell
.\geoip_converter.exe --dbip4 --dbip6 "C:\path\to\databases"
```

Each IP version is converted independently. On failure, the program reports the
error in the console and returns a non-zero exit code; a successfully generated
file for the other IP version remains available. A temporary file replaces the
old database only after conversion succeeds. If Windows prevents replacement
of a file that is in use, close the application using it and run the converter
again.

## Using the databases in FirewallX

Place the databases in a `geoip` subfolder next to `FirewallX.exe`:

```text
FirewallX.exe
geoip\geoipv4.bin
geoip\geoipv6.bin
```

The application opens these files at startup. A country flag appears on the
right of the remote address column; hovering over the flag shows the ASN and
organisation. If no country code is available but the ASN or organisation is
known, a separate grey flag with a question mark provides the same tooltip.
No flag is displayed if the database for that IP version is missing or corrupt,
or if the address has no country, ASN, or organisation data. No columns are
added, and address sorting and searching are unchanged. `.mmdb` files are not
supported.

All flags are embedded in the executable. GeoIP records are parsed and cached
by remote IP until the last displayed row using the record is released;
repainting and hovering do not repeat the database lookup. Flag icons are
reused with DPI-aware sizing.

## Filtering by country and autonomous system

The rule address picker provides four independent modes: **Country (IPv4)**,
**Country (IPv6)**, **Autonomous system (IPv4)**, and **Autonomous system (IPv6)**.
Choose an entry or enter a value manually, then click **Add**. These conditions
can be used for local and remote addresses. Entries within an address list are
combined with logical OR, like ordinary IP addresses, subnets, and address macros.

Countries are shown by their full names in the interface language. For manual
entry, use a two-letter ISO country code or an ASN from 1 to 4294967295, with an
optional `AS` prefix. Lists contain values from the database for the selected
IP family; ASN entries also show the organisation. ASNs are sorted by ascending
numeric number, not by label text. Typing an ASN or part of an organisation name
in the same field immediately filters the choices without regard to case;
clearing the field restores the full list. Select a matching entry or enter an
ASN manually, including when preparing rules on a computer without databases.

If `geoipv4.bin` or `geoipv6.bin` is missing or corrupt, affected rules and address
conditions are shown in red. An unavailable GeoIP condition matches no addresses
and does not turn into an "any address" condition; other alternatives in the same
list are evaluated independently. Conditions for the other IP family continue
to work. Country and ASN conditions are stored in the rules database regardless
of GeoIP file availability, without changing the existing IP address and macro
formats.

The application and service use the same GeoIP implementation. Country and ASN
catalogues are created only when the corresponding mode and IP family are first
selected in the address picker. Labels are reused while the window is open;
closing it releases all its catalogues. There is no permanent shared ASN
catalogue. Database traversal uses views into the source file's UTF-8 data and a
temporary offset bitmap; UTF-16 strings are created only for the final labels of
unique ASNs. The combo box preallocates storage and is not rebuilt if a filter
leaves the same set of choices. Rule matching reads only the numeric fields for
the specific IP, without allocating strings or building catalogues. Connection
tooltip records remain cached until the last row using them is released.

Restart the application and any running service after adding or replacing
databases: the database snapshot opened at startup is used until restart.

## Building the converter

The converter is part of the default build and is a dependency of the `FirewallX`
target. From the repository root, with the `build` CMake directory already
configured, run:

```powershell
cmake --build build --config Release --target FirewallX
```

This builds `build\Release\FirewallX.exe` and
`build\Release\geoip\geoip_converter.exe`. For Debug builds, the paths are
`build\Debug\FirewallX.exe` and `build\Debug\geoip\geoip_converter.exe`.
The converter is written to the `geoip` subfolder next to the application for
the selected configuration. A normal build using `build.bat` or without
`--target` also builds both executables. Building does not download source
databases or run conversion.

You can still build the converter separately:

```powershell
cmake --build build --config Release --target geoip_converter
```

To prepare GeoIP data for a Release build, place the source `.dat` files in
`build\Release\geoip` and run its `geoip_converter.exe`. The generated `.bin`
files will already be in the application's GeoIP folder. For a Debug build,
use `build\Debug\geoip` instead. If you specify a separate database directory
when running the converter, copy its generated `geoipv4.bin` and `geoipv6.bin`
to the `geoip` folder next to whichever copy of `FirewallX.exe` you run. The
converter itself is not required to run the application.

MSVC Release builds of the converter use the static C++ runtime, so no separate
runtime installation is required for the converter.

## Data sources and licences

Country names embedded in the string resources for all languages are based on
[Unicode CLDR](https://cldr.unicode.org/) and distributed under the
[Unicode License v3](Unicode-LICENSE.txt). Displaying them does not require
additional libraries or Windows language packs.

Mailfud states that its databases are based on MaxMind GeoLite2 and that the data
is subject to the [GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula).
DB-IP databases are a separate source; check the current
[DB-IP terms](https://db-ip.com/) before distributing or using them. DB-IP data
requires attribution: **IP geolocation data by [DB-IP](https://db-ip.com/)**.
Conversion does not change the source data's licensing terms.
