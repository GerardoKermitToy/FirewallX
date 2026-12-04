#pragma once
#include "Common.h"
#include "DebugCounters.h"
#include "UiKit.h"

#include <functional>
#include <string>

// Немодальное окно: таймер и сбор размеров существуют только пока оно открыто.
class DebugWindow {
public:
    struct DriverMemory {
        std::optional<uint64_t> wfp;
        std::optional<uint64_t> ndis;
    };

    ~DebugWindow() { Close(); }
    bool Show(HWND owner, HINSTANCE inst,
              std::function<void(DebugCounters::Snapshot&)> read,
              std::function<DriverMemory()> readDriverMemory = {},
              std::function<void()> requestWfpStats = {});
    void Close();
    HWND hwnd() const { return hwnd_; }
    static void OnLogLine(uint8_t level, const char* line, uint32_t length) noexcept;

private:
    static LRESULT CALLBACK Thunk(HWND, UINT, WPARAM, LPARAM);
    LRESULT Handle(HWND, UINT, WPARAM, LPARAM);
    bool Build(HINSTANCE inst);
    void Layout();
    void Refresh();
    void RefreshDriverMemory();
    void SwitchTab();
    void FlushWfpLog();
    void UpdateFonts();
    void Paint(HDC dc);
    int Sc(int px) const { return MulDiv(px, static_cast<int>(dpi_), 96); }

    HWND hwnd_ = nullptr, tabs_ = nullptr, list_ = nullptr;
    HWND note_ = nullptr, wfpLog_ = nullptr, close_ = nullptr;
    UINT dpi_ = 96;
    Ui::DialogColors colors_{};
    HFONT font_ = nullptr, semibold_ = nullptr;
    std::function<void(DebugCounters::Snapshot&)> read_;
    std::function<DriverMemory()> readDriverMemory_;
    std::function<void()> requestWfpStats_;
    DebugCounters::Snapshot last_;
    std::wstring busy_;
    // Читаются и изменяются только под общим мьютексом приёма логов.
    std::string pendingWfpLog_;
    bool clearWfpLog_ = false;
};
