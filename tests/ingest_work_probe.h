#pragma once

#include "VerdictSession.h"
#include <windows.h>
#include <cstddef>
#include <string>

namespace pmkext { class KextClient; }

// Счётчики и подмены существуют только в тестовой сборке Ingest.cpp.
namespace IngestWorkProbe {
struct Counts {
    size_t shapeHashes = 0;
    size_t tcpReads = 0;
    size_t dnsParses = 0;
    size_t processPathReads = 0;
    size_t policyMatches = 0;
    size_t serviceMaintenancePasses = 0;
    size_t serviceBandwidthRequests = 0;
    size_t serviceCleanRequests = 0;
};
inline thread_local Counts counts;
inline thread_local void (*beforePolicyMatch)() = nullptr;
inline thread_local void (*afterPolicyMatch)() = nullptr;
inline thread_local void (*afterServicePolicyLoad)() = nullptr;
inline thread_local bool (*enableRoutePolicies)() = nullptr;
inline thread_local void (*onConnectionsPaused)() = nullptr;
inline thread_local void (*beforeTransportStart)() = nullptr;
inline thread_local ULONGLONG (*serviceLoopClock)() = nullptr;
inline thread_local DWORD (*serviceLoopWait)(DWORD, const HANDLE*, DWORD, bool&, bool&) = nullptr;
void ServiceMaintenance(bool local, HANDLE blacklistUpdated = nullptr);
DWORD NdisMaintenanceWait(bool poll, bool additionsBlocked, ULONGLONG now, ULONGLONG nextReconcile);
void ResetDesktopConnections();
void ServiceProxyHandoff(const std::wstring& path, void (*check)(unsigned));
void NdisServiceProxyHandoff(const std::wstring& path, void (*check)(unsigned));
void SetRoutePolicyDriver(pmkext::KextClient* driver);
}

DriverVerdictRequest test_register_driver_verdict_request(uint64_t externalConnectionId);
