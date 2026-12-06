#pragma once

namespace RuleDbStorageTests {
namespace {

struct Database {
    wchar_t path[MAX_PATH]{};
    sqlite3* connection = nullptr;

    Database() {
        wchar_t directory[MAX_PATH]{};
        Check(GetTempPathW(MAX_PATH, directory) &&
              GetTempFileNameW(directory, L"fxs", 0, path),
              "cannot create database storage fixture");
        Check(sqlite3_open16(path, &connection) == SQLITE_OK,
              "cannot open database storage fixture");
        // Подключение настроек остаётся открытым во время работы RuleDb.
        Exec("PRAGMA encoding='UTF-8';"
             "CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
             "INSERT INTO settings VALUES('storage-keep', 'persisted-setting');");
    }

    ~Database() {
        sqlite3_close(connection);
        DeleteFileW(path);
    }

    void Exec(const char* sql) {
        Check(sqlite3_exec(connection, sql, nullptr, nullptr, nullptr) == SQLITE_OK,
              "cannot prepare database storage fixture");
    }

    int Scalar(const char* sql) {
        sqlite3_stmt* statement = nullptr;
        Check(sqlite3_prepare_v2(connection, sql, -1, &statement, nullptr) == SQLITE_OK &&
              sqlite3_step(statement) == SQLITE_ROW, "cannot inspect database storage");
        const int result = sqlite3_column_int(statement, 0);
        sqlite3_finalize(statement);
        return result;
    }

    std::string Text(const char* sql) {
        sqlite3_stmt* statement = nullptr;
        Check(sqlite3_prepare_v2(connection, sql, -1, &statement, nullptr) == SQLITE_OK &&
              sqlite3_step(statement) == SQLITE_ROW, "cannot inspect preserved database data");
        const auto* value = reinterpret_cast<const char*>(sqlite3_column_text(statement, 0));
        const std::string result = value ? value : "";
        sqlite3_finalize(statement);
        return result;
    }

    std::string Bytes() const {
        HANDLE file = CreateFileW(path, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        Check(file != INVALID_HANDLE_VALUE, "cannot read database file bytes");
        LARGE_INTEGER length{};
        Check(GetFileSizeEx(file, &length) && length.QuadPart > 0 && length.QuadPart < MAXDWORD,
              "unexpected database fixture size");
        std::string bytes(static_cast<size_t>(length.QuadPart), '\0');
        DWORD read = 0;
        Check(ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) &&
              read == bytes.size(), "cannot read complete database file");
        CloseHandle(file);
        return bytes;
    }

    void CheckClean() {
        Check(Scalar("PRAGMA auto_vacuum;") == 1,
              "database does not reclaim freed pages automatically");
        Check(Scalar("PRAGMA freelist_count;") == 0,
              "database still contains freed pages after saving");
        Check(Text("PRAGMA integrity_check;") == "ok", "database compaction damaged the file");
        Check(Text("SELECT value FROM settings WHERE key='storage-keep';") == "persisted-setting",
              "database compaction changed application settings");
    }
};

Rule AddressRule(const wchar_t* name, unsigned count) {
    Rule rule;
    rule.appPath = std::wstring(L"C:\\DatabaseStorageTests\\") + name + L".exe";
    rule.appName = name;
    rule.name = name;
    rule.autoName = false;
    rule.conds = count ? CondRemoteAddr | CondLocalAddr : CondNone;
    for (unsigned i = 0; i < count; ++i)
        rule.remoteAddrs.push_back({V4(10, static_cast<uint8_t>(i >> 16),
            static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i)), -1});
    rule.localAddrs = rule.remoteAddrs;
    return rule;
}

void TestSavingAndRemoving() {
    Database database;
    RuleStore store;
    std::wstring error;
    Check(store.AttachDatabase(database.path, error), "cannot attach storage test database");
    Rule kept = AddressRule(L"storage-kept", 1);
    store.Add(kept);
    const int initialPages = database.Scalar("PRAGMA page_count;");
    Rule imported = AddressRule(L"storage-imported-marker", 32768);
    store.Add(imported);
    const int largePages = database.Scalar("PRAGMA page_count;");
    Check(store.dbError().empty() && largePages > initialPages + 100,
          "large address filter did not grow the database");
    Check(database.Bytes().find("10.0.127.255") != std::string::npos,
          "large address filter was not written to the file");

    // Уменьшение фильтра должно освобождать overflow-страницы уже при COMMIT.
    imported.remoteAddrs.resize(1);
    imported.localAddrs.resize(1);
    Check(store.Update(imported) && store.dbError().empty(), "cannot shrink imported filter");
    Check(database.Scalar("PRAGMA page_count;") < largePages / 2,
          "shrinking imported filter leaves unused pages in the database file");
    database.CheckClean();
    Check(database.Bytes().find("10.0.127.255") == std::string::npos,
          "shrinking imported filter leaves deleted addresses in the file");

    // Повторяем исходный сценарий: большой фильтр, затем удаление программы.
    imported = AddressRule(L"storage-imported-marker", 32768);
    store.Add(imported);
    store.RemoveApp(imported.appPath);
    Check(store.dbError().empty() && store.Count() == 1,
          "removing application did not save the remaining rules");
    Check(database.Scalar("PRAGMA page_count;") <= initialPages + 1,
          "removing imported application did not shrink the database");
    database.CheckClean();
    Check(database.Bytes().find("storage-imported-marker") == std::string::npos,
          "removed application remains in database bytes");

    // Маленькая запись делит страницу с действующим правилом: одного auto_vacuum мало.
    // Повторное открытие проверяет, что secure_delete включается для каждого соединения.
    for (int attempt = 0; attempt < 2; ++attempt) {
        store.DetachDatabase();
        Check(store.AttachDatabase(database.path, error), "cannot reopen storage test database");
        Rule small = AddressRule(L"storage-small-deleted-marker", 1);
        store.Add(small);
        Check(store.dbError().empty() &&
              database.Bytes().find("storage-small-deleted-marker") != std::string::npos,
              "small rule was not written to the file");
        store.RemoveApp(small.appPath);
        Check(store.dbError().empty() && store.Count() == 1,
              "cannot remove small application rule");
        Check(database.Bytes().find("storage-small-deleted-marker") == std::string::npos,
              "deleted rule bytes remain in a page containing live rules");
        database.CheckClean();
    }
    Rule actual;
    Check(store.Get(kept.id, actual) && actual.remoteAddrs == kept.remoteAddrs &&
          actual.localAddrs == kept.localAddrs && actual.name == kept.name,
          "database cleanup changed retained rule");
}

void TestExistingDatabase() {
    Database database;
    std::wstring error;
    Rule kept = AddressRule(L"storage-legacy-kept", 2);
    Rule imported = AddressRule(L"storage-legacy-deleted-marker", 32768);
    Rule small = AddressRule(L"storage-legacy-small-marker", 1);
    kept.id = 1;
    imported.id = 2;
    small.id = 3;
    const std::wstring interfaceName = L"Сеть café 网络";
    {
        RuleDb seed;
        Check(seed.Open(database.path, error) && seed.SaveAll({kept, imported, small}, error,
              {{kept.appPath, RuleInheritance::Enabled}}, {{kept.appPath, interfaceName, true}}),
              "cannot prepare existing rules database");
    }
    // Воспроизводим старый формат хранения с мусором в свободных и занятых страницах.
    database.Exec("PRAGMA auto_vacuum=NONE; VACUUM; PRAGMA secure_delete=OFF;"
                  "DELETE FROM rules WHERE id IN (2, 3);");
    const int previousPages = database.Scalar("PRAGMA page_count;");
    const int schemaVersion = database.Scalar("PRAGMA user_version;");
    Check(database.Scalar("PRAGMA freelist_count;") > 100 &&
          database.Bytes().find("storage-legacy-small-marker") != std::string::npos,
          "existing database fixture does not contain deleted data");
    {
        RuleStore store;
        Check(store.AttachDatabase(database.path, error), "cannot update existing database storage");
        Rule actual;
        Check(store.Count() == 1 && store.Get(kept.id, actual) && actual.name == kept.name &&
              actual.remoteAddrs == kept.remoteAddrs && actual.localAddrs == kept.localAddrs &&
              store.GetInheritance(kept.appPath) == RuleInheritance::Enabled &&
              store.GetPreferredInterface(kept.appPath) == interfaceName &&
              store.GetBlockOtherInterfaces(kept.appPath),
              "updating existing database storage lost rules or application settings");
        Check(database.Scalar("PRAGMA user_version;") == schemaVersion,
              "storage cleanup changed the rules schema version");
        Check(database.Scalar("PRAGMA page_count;") < previousPages / 2,
              "updating existing database did not reclaim unused disk space");
        database.CheckClean();
        const auto bytes = database.Bytes();
        Check(bytes.find("storage-legacy-deleted-marker") == std::string::npos &&
              bytes.find("storage-legacy-small-marker") == std::string::npos &&
              bytes.find("10.0.127.255") == std::string::npos,
              "updating existing database left deleted data in the file");
    }
}

void TestOverlappingAddressLists() {
    Database database;
    Rule source = AddressRule(L"overlapping-addresses", 0);
    source.id = 1;
    source.conds = CondRemoteAddr | CondLocalAddr;
    source.action = RuleAction::Block;
    const std::string raw =
        "192.168.37.223;2001:db8::ffff/128;192.168.37.192/27;192.168.37.192/26;"
        "192.168.37.223/32;192.168.37.224/27;2001:db8::/64;2001:db8::8000/113;"
        "192.168.37.192/26;0.0.0.2";
    {
        RuleDb seed;
        std::wstring error;
        Check(seed.Open(database.path, error) && seed.SaveAll({source}, error),
              "cannot seed overlapping-address database");
    }
    for (bool once : {false, true}) {
        // Записываем ненормализованные данные напрямую: старые БД могут
        // содержать дубли, вложенные CIDR и произвольный порядок строк.
        const std::string sql = "UPDATE rules SET remote_addrs='" + raw + "', local_addrs='" + raw + "';";
        database.Exec(sql.c_str());
        RuleStore store;
        std::wstring error;
        Check(once ? store.LoadOnce(database.path, error) : store.AttachDatabase(database.path, error),
              "cannot load overlapping-address database");
        Rule actual;
        Check(store.Get(source.id, actual) && actual.remoteAddrs.size() == 3 &&
              actual.localAddrs == actual.remoteAddrs,
              "database address lists retained duplicates or covered CIDR");
        Check(actual.remoteAddrs[0].addr == V4(0, 0, 0, 2) && actual.remoteAddrs[0].prefix == -1 &&
              actual.remoteAddrs[1].addr == V4(192, 168, 37, 192) && actual.remoteAddrs[1].prefix == 26 &&
              actual.remoteAddrs[2].prefix == 64 && actual.remoteAddrs[2].addr.family == AF_INET6,
              "database address list is not ordered for binary search");
        Check(database.Text("SELECT remote_addrs FROM rules;") == raw,
              "loading a database unexpectedly rewrote its address list");
        MatchQuery query = Query(Proto::Tcp, Dir::Out);
        query.appPath = source.appPath;
        for (unsigned suffix = 0; suffix < 256; ++suffix) {
            query.localAddr = query.remoteAddr = V4(192, 168, 37, static_cast<uint8_t>(suffix));
            RuleAction action = RuleAction::Allow;
            Check(store.MatchVerdict(query, action) == (suffix >= 192),
                  "binary search through loaded overlaps changed IPv4 coverage");
        }
        for (const wchar_t* text : {L"2001:db8::", L"2001:db8::abcd", L"2001:db8::ffff:ffff:ffff:ffff"}) {
            Check(ParseIpAddr(text, query.remoteAddr), "invalid loaded-overlap IPv6 fixture");
            query.localAddr = query.remoteAddr;
            Check(Matches(store, query), "binary search through loaded overlaps lost an IPv6 address");
        }
        Check(ParseIpAddr(L"2001:db8:0:1::", query.remoteAddr), "invalid IPv6 gap fixture");
        query.localAddr = query.remoteAddr;
        Check(!Matches(store, query), "loaded IPv6 overlaps bridged an address gap");
        query.localAddr = query.remoteAddr = V4(0, 0, 0, 2);
        Check(Matches(store, query), "loaded overlaps lost an independent exact address");
        if (!once) {
            Check(store.Update(actual) && store.dbError().empty(), "cannot save prepared address list");
            Check(database.Text("SELECT remote_addrs FROM rules;") ==
                  "0.0.0.2;192.168.37.192/26;2001:db8::/64",
                  "saving a prepared rule retained redundant address records");
        }
    }
}

} // namespace

void Run() {
    TestSavingAndRemoving();
    TestExistingDatabase();
    TestOverlappingAddressLists();
}

} // namespace RuleDbStorageTests
