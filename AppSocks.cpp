#include "Rules.h"
#include "RuleDb.h"
#include "StringRes.h"
#include <algorithm>

AppSocksSetting RuleStore::GetSocksProxy(std::wstring_view appPath) const {
    std::lock_guard lock(mtx_);
    for (const auto& setting : appSocks_)
        if (EqualNoCase(setting.appPath, appPath)) return setting;
    AppSocksSetting setting;
    setting.appPath = appPath;
    return setting;
}

void RuleStore::SetAppSourceHandler(SocksProxy::Runtime::SourceHandler handler) {
    std::lock_guard lock(mtx_);
    socksRuntime_.Configure(appInterfaceHandler_, std::move(handler), enableRoutePolicies_);
    SyncSocksLocked();
}

void RuleStore::SyncSocksLocked() {
    // Имя туннеля и свёрнутый путь вычисляются при изменении настроек,
    // а не на каждом соединении. Индексы обновляет общий watcher интерфейсов.
    appSocksInterfaces_.clear();
    const auto snapshot = net::SharedNetworkInterfaces().GetSnapshot();
    for (const auto& setting : appSocks_) {
        if (!setting.enabled || !setting.blockOtherInterfaces || setting.appPath.empty()) continue;
        std::wstring name;
        SocksProxy::InterfaceName(setting, name);
        appSocksInterfaces_[HashTextNoCase(setting.appPath)].push_back(
            {FoldCaseCopy(setting.appPath), ResolveInterfaceFilter(name, snapshot)});
    }
    UpdateAppInterfacesUsedLocked();
    socksRuntime_.Sync(appSocks_, appInterfacesActive_);
}

void RuleStore::LoadSocksLocked(std::vector<AppSocksSetting> settings) {
    // Сначала отменяем старое поколение worker-а: оно не должно вернуть source
    // после сброса. Новое поколение включается после загрузки LUID-предпочтений.
    socksRuntime_.Sync(settings, false);
    for (const auto& previous : appSocks_) {
        if (!previous.enabled) continue;
        const bool retained = std::any_of(settings.begin(), settings.end(), [&](const auto& current) {
            return current.enabled && EqualNoCase(previous.appPath, current.appPath);
        });
        // LUID 0 снимает обе source-политики. Общая очередь откладывает сброс
        // неактивной службы до возврата управления и применяет его до нового LUID.
        if (!retained) ResetAppInterfaceLocked(previous.appPath);
    }
    appSocks_ = std::move(settings);
}

void RuleStore::StopUnusedSocksProxyLocked(const AppSocksSetting& setting) const {
    std::wstring name;
    if (!SocksProxy::InterfaceName(setting, name)) return;
    // Сравниваем имена событий, а не текст endpoint: префикс и ведущие нули
    // порта не разделяют туннели, а учётные данные и IPv6 входят в контрольную сумму.
    for (const auto& current : appSocks_) {
        std::wstring currentName;
        if (current.enabled && SocksProxy::InterfaceName(current, currentName) && currentName == name)
            return;
    }
    SocksProxy::Stop(setting);
}

bool RuleStore::RemoveSocksProxyLocked(std::wstring_view path) {
    const auto found = std::find_if(appSocks_.begin(), appSocks_.end(), [&](const auto& value) {
        return EqualNoCase(value.appPath, path);
    });
    if (found == appSocks_.end()) return false;
    const AppSocksSetting removed = *found;
    appSocks_.erase(found);
    SyncSocksLocked();
    if (removed.enabled) {
        socksRuntime_.Clear(removed.appPath);
        StopUnusedSocksProxyLocked(removed);
    }
    return true;
}

void RuleStore::StopUnusedSocksProxy(const AppSocksSetting& setting) const {
    std::lock_guard lock(mtx_);
    StopUnusedSocksProxyLocked(setting);
}

bool RuleStore::SetSocksProxy(AppSocksSetting setting, const SocksProxy::Addresses* ready,
                             std::wstring& error, bool stopUnused) {
    if (setting.appPath.empty()) return false;
    std::lock_guard lock(mtx_);
    const auto found = std::find_if(appSocks_.begin(), appSocks_.end(), [&](const auto& value) {
        return EqualNoCase(value.appPath, setting.appPath);
    });
    if (found == appSocks_.end() && setting.endpoint.empty() && setting.username.empty() &&
        setting.password.empty() && !setting.ipv6 && !setting.enabled && setting.blockOtherInterfaces) return true;
    const std::wstring path = setting.appPath;
    const auto previous = appSocks_;
    const auto interfaces = AppInterfaceSettingsLocked();
    const auto old = found == appSocks_.end() ? AppSocksSetting{} : *found;
    if (old.enabled && setting.enabled && !old.SameProxy(setting)) return false;
    if (!ready && setting == old) return true;
    if (setting.enabled && (!SocksProxy::Valid(setting) || (!old.enabled && !ready))) return false;
    uint64_t oldLuid = 0;
    for (const auto& preference : interfaces) {
        if (!EqualNoCase(preference.appPath, setting.appPath) || preference.interfaceName.empty()) continue;
        const auto snapshot = net::SharedNetworkInterfaces().GetSnapshot();
        const auto* entry = snapshot ? snapshot->FindActiveByName(preference.interfaceName) : nullptr;
        oldLuid = entry ? entry->luid : 0;
    }
    if (setting.enabled && ready) {
        const DWORD status = socksRuntime_.Apply(setting.appPath, *ready, oldLuid);
        if (status) {
            error = LoadStringResFmt(IDS_SOCKS_ERROR_FMT, status, FormatWinError(status).c_str());
            return false;
        }
        RemoveAppInterfaceLocked(setting.appPath);
        // setAppSource уже снял LUID: отложенный SetAppInterface(0) стёр бы source-политику.
        std::erase_if(appInterfaceResets_, [&](const auto& path) { return EqualNoCase(path, setting.appPath); });
    }
    if (found == appSocks_.end()) appSocks_.push_back(std::move(setting));
    else *found = std::move(setting);
    if (!ready && old.enabled && !setting.enabled) {
        SyncSocksLocked();
        socksRuntime_.Clear(path);
        if (stopUnused) StopUnusedSocksProxyLocked(old);
    }
    if (db_ && !db_->SaveAll(rules_, error, InheritanceSettingsLocked(), AppInterfaceSettingsLocked(), appSocks_)) {
        dbErr_ = error;
        // Отключение остаётся выполненным и при ошибке сохранения; окон не показываем.
        if (!ready && !setting.enabled) { ++version_; SyncSocksLocked(); return false; }
        if (ready) socksRuntime_.Restore(path, oldLuid);
        appSocks_ = previous;
        if (ready) LoadAppInterfacesLocked(interfaces);
        ++version_;
        SyncSocksLocked();
        return false;
    }
    dbErr_.clear();
    UpdateAppInterfacesUsedLocked();
    ++version_;
    SyncSocksLocked();
    return true;
}

bool RuleStore::RestoreSocksProxy(const AppSocksSetting& setting, const std::wstring& interfaceName,
                                 bool blockOtherInterfaces, const SocksProxy::Addresses* ready,
                                 std::wstring& error) {
    if (setting.appPath.empty() ||
        (setting.enabled && (!ready || !SocksProxy::Valid(setting) || !interfaceName.empty()))) return false;
    std::lock_guard lock(mtx_);
    const auto previousInterfaces = AppInterfaceSettingsLocked();
    auto interfaces = previousInterfaces;
    std::erase_if(interfaces, [&](const auto& value) { return EqualNoCase(value.appPath, setting.appPath); });
    if (!interfaceName.empty() || blockOtherInterfaces)
        interfaces.push_back({setting.appPath, interfaceName, blockOtherInterfaces});

    auto settings = appSocks_;
    const auto found = std::find_if(settings.begin(), settings.end(), [&](const auto& value) {
        return EqualNoCase(value.appPath, setting.appPath);
    });
    const AppSocksSetting replaced = found == settings.end() ? AppSocksSetting{} : *found;
    // Пустая исходная настройка не оставляет новую запись после отмены редактора.
    if (setting.endpoint.empty() && setting.username.empty() && setting.password.empty() &&
        !setting.ipv6 && !setting.enabled && setting.blockOtherInterfaces) {
        if (found != settings.end()) settings.erase(found);
    } else if (found == settings.end()) settings.push_back(setting);
    else *found = setting;

    // SOCKS и предпочтительный интерфейс возвращаются одной транзакцией БД.
    // Ошибка сохранения не должна закрыть редактор или изменить текущие политики.
    if (db_ && !db_->SaveAll(rules_, error, InheritanceSettingsLocked(), interfaces, settings)) {
        dbErr_ = error;
        return false;
    }
    socksRuntime_.Sync(settings, false);
    if (setting.enabled) {
        const DWORD status = socksRuntime_.Apply(setting.appPath, *ready);
        if (status) {
            error = LoadStringResFmt(IDS_SOCKS_ERROR_FMT, status, FormatWinError(status).c_str());
            std::wstring rollbackError;
            if (db_ && !db_->SaveAll(rules_, rollbackError, InheritanceSettingsLocked(),
                                      previousInterfaces, appSocks_)) {
                dbErr_ = rollbackError;
                error += L"\n" + rollbackError;
            } else dbErr_.clear();
            SyncSocksLocked();
            return false;
        }
        RemoveAppInterfaceLocked(setting.appPath);
        // Сброс старого LUID не должен стереть только что восстановленные source.
        std::erase_if(appInterfaceResets_, [&](const auto& path) { return EqualNoCase(path, setting.appPath); });
    } else if (replaced.enabled) {
        socksRuntime_.Clear(setting.appPath);
    }
    appSocks_ = std::move(settings);
    LoadAppInterfacesLocked(std::move(interfaces));
    if (replaced.enabled) StopUnusedSocksProxyLocked(replaced);
    dbErr_.clear();
    ++version_;
    SyncSocksLocked();
    return true;
}
