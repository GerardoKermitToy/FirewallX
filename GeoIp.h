#pragma once

#include "Common.h"
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// Читает преобразованные бинарные базы. Кэш записей живёт до освобождения последней строки.
// Lookup и его ссылки используются в одном потоке; каталоги и AttributesAt — из любых потоков.
// OpenDirectory допустим только до начала работы потребителей.
class GeoIp {
public:
    struct Attributes {
        uint16_t country = 0;       // два символа ISO: старший байт, младший байт
        uint32_t asn = 0;
    };
    struct Choice {
        std::wstring text;
        uint32_t value = 0;
    };
    struct Record : Attributes {
        explicit Record(std::wstring value);
        std::wstring text;          // исходные данные, включая код страны
        std::wstring details;       // готовая подсказка: ASN и организация
    };
    using Text = std::shared_ptr<const Record>;

    GeoIp();
    ~GeoIp();
    GeoIp(const GeoIp&) = delete;
    GeoIp& operator=(const GeoIp&) = delete;

    // Общая база приложения и службы: <каталог EXE>\geoip, открывается один раз.
    static GeoIp& Shared();
    static std::wstring CountryCode(uint16_t country);

    // Достаточно одной исправной базы: для отсутствующей версии IP результат пустой.
    bool OpenDirectory(std::wstring_view directory);
    bool available() const;
    bool available(uint16_t family) const;
    Text Lookup(const IpAddr& address);
    size_t cacheSize() const;

    // Каталоги создаются по запросу и принадлежат вызывающему окну, а не общей базе.
    std::vector<uint16_t> Countries(uint16_t family) const;
    std::vector<Choice> AutonomousSystems(uint16_t family) const;
    // Числовые поля нужной записи читаются без строковых выделений и общего каталога.
    Attributes AttributesAt(const IpAddr& address) const;

private:
    struct State;
    std::shared_ptr<State> state_;
};
