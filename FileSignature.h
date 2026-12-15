#pragma once

#include <windows.h>
#include <string>

namespace FileSignature {

// Дескриптор удерживает проверенный файл от изменения и замены до применения правил.
class TrustedFile {
public:
    explicit TrustedFile(const std::wstring& path, bool verifySignature = true);
    ~TrustedFile();

    TrustedFile(const TrustedFile&) = delete;
    TrustedFile& operator=(const TrustedFile&) = delete;
    TrustedFile(TrustedFile&& other) noexcept;
    TrustedFile& operator=(TrustedFile&& other) noexcept;

    // Открытый файл может удерживаться без проверки подписи по настройке шаблона.
    bool available() const noexcept { return file_ != INVALID_HANDLE_VALUE; }
    explicit operator bool() const noexcept { return trusted_; }

private:
    HANDLE file_ = INVALID_HANDLE_VALUE;
    bool trusted_ = false;
};

} // namespace FileSignature
