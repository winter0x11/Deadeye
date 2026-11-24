// src/core/triage.hpp
// Deadeye Defensive Triage Threat Engine
#pragma once

#include "core/scoring.hpp"
#include "core/memsource.hpp"
#include "core/live_source.hpp"
#include <vector>
#include <string>
#include <memory>
#include <atomic>

// Shannon entropy profile for a single region (page-wise and aggregated)
struct PageEntropyProfile
{
    double avg_entropy = -1.0;
    double max_entropy = -1.0;
    std::string ascii_profile;
    bool is_sampled = false;
    size_t total_pages = 0;
    size_t valid_pages = 0;

    // Contiguous high-entropy blob tracking:
    size_t max_consecutive_high_entropy_pages = 0; // Run of consecutive pages with entropy >= 7.5
    uintptr_t high_entropy_blob_addr = 0;          // Start address of the detected blob
    SIZE_T high_entropy_blob_size = 0;             // Size in bytes of the detected blob
    double high_entropy_blob_avg = 0.0;            // Average entropy of the detected blob
};

enum class EvidenceObservationType : uint8_t
{
    DirectObservation = 0, // Directly observed PE headers or active kernel transitions
    Heuristic,             // Rule-based, statistical, or behavioral inference
    CorrelatedContext      // Supporting indicator co-occurring with primary threat
};

struct TriageEvidenceItem
{
    std::string rule_name;
    EvidenceObservationType observation_type = EvidenceObservationType::Heuristic;
    int severity_points = 0;
    int confidence_points = 0; // 0 to 100
    std::string description;
};

// Triage finding for an individual region
struct TriageFinding
{
    size_t region_index = 0;
    uintptr_t base = 0;
    SIZE_T size = 0;
    uintptr_t alloc_base = 0;
    DWORD type = 0;
    DWORD protect = 0;
    DWORD alloc_protect = 0;
    int severity_score = 0;
    int confidence_score = 0;         // 0 to 100: confidence that finding represents malicious/anomalous activity
    std::string severity_label;       // "CRIT", "HIGH", "MED", "LOW", "CLEAN"
    std::string confidence_label;     // "CONFIRMED", "HIGH", "MED", "LOW", "INFORMATIONAL"
    std::vector<std::string> flags;   // "INJECTED_PE", "UNLINKED_MODULE", "WRITE_THEN_FLIP", "PRIVATE_RWX", "UNBACKED_EXEC", "BEHAVIOR_UNPACK", "SLEEP_OBFUSCATION"
    std::vector<std::string> reasons; // Detailed explanation strings with point values
    std::vector<TriageEvidenceItem> evidence_items; // Detailed explainable evidence breakdown
    bool is_likely_jit = false;       // Detected pattern typical of runtime JIT (.NET/Java/V8)
};

struct RegionEntropyJson
{
    uintptr_t base = 0;
    double avg_entropy = -1.0;
    double max_entropy = -1.0;
    std::string ascii_profile;
    size_t max_consecutive_high_entropy_pages = 0;
    uintptr_t high_entropy_blob_addr = 0;
    SIZE_T high_entropy_blob_size = 0;
};

// Triage report for the entire process or memory source
struct TriageReport
{
    DWORD pid = 0;
    std::string source_description;
    MemorySourceKind source_kind = MemorySourceKind::Live;
    uintptr_t source_base = 0;
    bool protection_is_synthetic = false;
    bool wow64_unsupported = false;
    std::vector<std::string> rules_not_evaluated;
    std::vector<TriageFinding> findings;
    std::vector<RegionEntropyJson> entropy_profiles;
    std::string limitations_disclaimer =
        "Absence of findings does not guarantee process memory is benign or free of threats; "
        "dormant payloads, unmapped memory, and advanced in-memory evasion may not be detected.";
};

PageEntropyProfile compute_region_entropy_profile(MemorySource &source, uintptr_t base, SIZE_T size,
                                                  DWORD type = 0, DWORD protect = 0,
                                                  SIZE_T full_scan_max_size = 16 * 1024 * 1024,
                                                  bool force_full_scan = false);

TriageReport run_source_triage(std::shared_ptr<MemorySource> source,
                               std::vector<RegionInfo> &regions,
                               std::atomic<bool> *abort_flag = nullptr,
                               void (*progress_cb)(SIZE_T current, SIZE_T total, void *user_data) = nullptr,
                               void *user_data = nullptr);

inline TriageReport run_process_triage(HANDLE proc, DWORD pid, std::vector<RegionInfo> &regions,
                                       std::atomic<bool> *abort_flag = nullptr,
                                       void (*progress_cb)(SIZE_T current, SIZE_T total, void *user_data) = nullptr,
                                       void *user_data = nullptr)
{
    auto live_src = std::make_shared<LiveProcessSource>(pid, proc, false);
    return run_source_triage(live_src, regions, abort_flag, progress_cb, user_data);
}
