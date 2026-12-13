#pragma once

#include "VerdictSession.h"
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
};
inline thread_local Counts counts;
inline thread_local void (*beforePolicyMatch)() = nullptr;
inline thread_local void (*afterPolicyMatch)() = nullptr;
inline thread_local void (*afterServicePolicyLoad)() = nullptr;
inline thread_local bool (*enableRoutePolicies)() = nullptr;
inline thread_local void (*onConnectionsPaused)() = nullptr;
void ResetDesktopConnections();
void ServiceProxyHandoff(const std::wstring& path, void (*check)(unsigned));
void NdisServiceProxyHandoff(const std::wstring& path, void (*check)(unsigned));
void SetRoutePolicyDriver(pmkext::KextClient* driver);
}

DriverVerdictRequest test_register_driver_verdict_request(uint64_t externalConnectionId);
