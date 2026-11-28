// src/core/finding.hpp
// Deadeye Defensive Triage Common Finding Structure & Serialization
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace core {

enum class FindingCategory : uint8_t
{
    Observed = 0,   // Directly observed factual properties (e.g., layout, region size, state)
    Indicator = 1,  // Heuristic suspicion or anomaly (e.g., RWX permission, high entropy, unbacked exec)
    Confirmed = 2   // Concrete rule or signature match (e.g., byte pattern hit, known tool artifact)
};

enum class FindingSeverity : uint8_t
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3
};

enum class FindingConfidence : uint8_t
{
    Low = 0,
    Medium = 1,
    High = 2
};

std::string finding_category_to_string(FindingCategory cat);
std::string finding_severity_to_string(FindingSeverity sev);
std::string finding_confidence_to_string(FindingConfidence conf);

FindingCategory finding_category_from_string(const std::string &s);
FindingSeverity finding_severity_from_string(const std::string &s);
FindingConfidence finding_confidence_from_string(const std::string &s);

// Common Finding structure used across all Deadeye checks
struct Finding
{
    std::string finding_id;
    std::string check_name;
    DWORD pid = 0;
    std::string process_name;
    uintptr_t region_base = 0;
    uintptr_t allocation_base = 0;
    SIZE_T size = 0;
    FindingCategory category = FindingCategory::Observed;
    FindingSeverity severity = FindingSeverity::Info;
    FindingConfidence confidence = FindingConfidence::Low;
    std::vector<std::string> evidence;
    std::string explanation;

    // Optional specific match address for point hits (e.g. pattern search hits)
    uintptr_t match_address = 0;
    DWORD protect = 0;
    DWORD type = 0;
    std::string preview_hex;
    std::string preview_ascii;

    // Validates and enforces detection rule semantics:
    // Only a signature or rule match may produce the confirmed category.
    // Layout, permissions or entropy alone can never be confirmed.
    bool validate() const;
    void enforce_rules();
};

// Generates a unique sequential finding ID: FIND-0001, FIND-0002...
std::string generate_finding_id();

// Serialization: Human-Readable
std::string format_finding_text(const Finding &f);
std::string format_findings_table(const std::vector<Finding> &findings);

// Serialization: JSON
std::string export_finding_json(const Finding &f, bool pretty = true);
std::string export_findings_json(const std::vector<Finding> &findings, bool pretty = true);

} // namespace core
