#include "ServiceControl.h"

// Тестам без ServiceControl.cpp нужен только режим запуска, без настоящей службы.
namespace FirewallX {
Mode g_runMode = Mode::Desktop;
}
