#pragma once
#include "Common.h"

namespace FirewallX {

// ---------------------------------------------------------------------------
// Единственная оконная копия во всех сеансах Windows. Служба этот объект
// не создаёт: в wWinMain её маршрут заканчивается до Acquire().
// Запрос открытия хранится в событии, даже пока первая копия создаёт окно.
// ---------------------------------------------------------------------------
class SingleInstance {
public:
    SingleInstance() = default;
    ~SingleInstance() { Release(); }
    SingleInstance(const SingleInstance&) = delete;
    SingleInstance& operator=(const SingleInstance&) = delete;

    // true — получено исключительное владение; иначе процесс должен выйти.
    // error() отличает ошибку проверки от обычного повторного запуска.
    bool Acquire(bool activateExisting = true);
    void Release();
    bool owned() const { return owned_; }
    DWORD error() const { return error_; }

    // Подключить готовое окно к событию без опроса и ожидания UI из callback.
    bool Watch(HWND window);
    void StopWatching();

    // Сообщение обрабатывается существующим оконным маршрутом, включая диалоги.
    static UINT ActivateMessage();
    // Успех означает, что запрос сохранён, а не что окно уже обработало его.
    static bool ActivateRunning();

private:
    HANDLE mutex_ = nullptr;
    HANDLE activation_ = nullptr;
    HANDLE wait_ = nullptr;
    bool owned_ = false;
    DWORD error_ = ERROR_SUCCESS;
};

} // namespace FirewallX
