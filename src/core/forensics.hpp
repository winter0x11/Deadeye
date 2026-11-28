// src/core/forensics.hpp
// Deadeye Binary Modification Forensics & Patch Pattern Analysis Engine
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <memory>
#include <functional>
#include <atomic>

#include "core/memsource.hpp"
#include "core/timeline.hpp"
#include "core/pe_integrity.hpp"

namespace core {

enum class ForensicsCategory : uint32_t
{
    BinaryModification = 0,     // Static PE header, section, overlay, timestamp, checksum anomalies
    PatchPattern,               // NOP runs, INT3 runs, branch inversions, prologue alterations, hook stubs
    DebuggerArtifact,           // Recognizable signatures of x64dbg, OllyDbg, WinDbg, IDA, Ghidra, etc.
    MemoryModification,         // Memory vs disk code changes, altered data sections
    InlineHook,                 // Function redirection / jumps into non-image or detour memory
    PeStructuralAnomaly         // Slack space code caves, alignment violations, virtual tail modifications
};

enum class ForensicsSeverity : uint32_t
{
    Critical = 0,               // Confirmed active tampering, inline hooks, patched security checks
    High,                       // Appended overlays with executable code, modified .text, debugger patch artifacts
    Medium,                     // Unusual section permissions (e.g. W+X), modified timestamp, NOP/INT3 padding anomalies
    Low,                        // Inconsistent checksum, non-standard section names, PDB path anomalies
    Informational               // Expected loader fixups, benign compiler padding, compiler metadata
};

enum class ForensicsConfidence : uint32_t
{
    Confirmed = 0,              // 100% verified mismatch against original disk baseline or exact tool signature
    High,                       // Distinct patch pattern (e.g. inverted jump at conditional check, altered prologue)
    Medium,                     // Heuristic anomaly (e.g. excessive NOP sequence, unusual section characteristics)
    Low                         // Inconclusive observation (e.g. zeroed timestamp, stripped debug directory)
};

std::string forensics_category_to_string(ForensicsCategory cat);
std::string forensics_severity_to_string(ForensicsSeverity sev);
std::string forensics_confidence_to_string(ForensicsConfidence conf);

struct DebuggerArtifactSignature
{
    std::string tool_name;             // e.g. "x64dbg / x32dbg", "OllyDbg", "WinDbg", "IDA Pro", "Ghidra"
    std::string artifact_description;  // e.g. "x64dbg .1337 patch file header / breakpoint table"
    std::string detection_rule;        // Rule ID or pattern description
    std::string applicable_types;      // "PE x86/x64, Memory"
    std::string reference_source;      // e.g. "x64dbg Documentation & ScyllaHide v1.4"
    std::string known_limitations;     // e.g. "Generic 0xCC padding may occur in debug builds"
    ForensicsConfidence confidence = ForensicsConfidence::High;
};

struct ForensicsFinding
{
    std::string title;
    ForensicsCategory category = ForensicsCategory::BinaryModification;
    ForensicsSeverity severity = ForensicsSeverity::Medium;
    ForensicsConfidence confidence = ForensicsConfidence::Medium;

    uint64_t file_offset = 0;
    uint32_t rva = 0;
    uintptr_t virtual_address = 0;
    size_t length = 0;

    std::vector<uint8_t> original_bytes; // From baseline on-disk PE if available
    std::vector<uint8_t> current_bytes;  // From current file or live memory

    std::string disassembly;
    std::string technical_explanation;
    std::string detection_method;
    std::string supporting_evidence;

    std::string tool_attribution;        // If debugger artifact, the tool name
    bool has_baseline = false;
};

struct ForensicsReport
{
    std::string target_name;
    std::string file_path;
    DWORD pid = 0;
    bool is_live_process = false;
    uint64_t analysis_timestamp = 0;

    // Target metadata
    std::string architecture; // "x86" or "x64"
    uintptr_t image_base = 0;
    uint32_t image_size = 0;
    uint32_t entry_point_rva = 0;
    uint32_t file_alignment = 0;
    uint32_t section_alignment = 0;
    uint32_t timestamp = 0;
    std::string timestamp_str;
    uint32_t pe_checksum = 0;
    uint32_t calculated_checksum = 0;
    bool checksum_matched = false;
    std::string pdb_path;
    size_t section_count = 0;
    uint64_t file_size = 0;
    uint64_t overlay_offset = 0;
    uint64_t overlay_size = 0;

    std::vector<ForensicsFinding> findings;

    // Counts
    size_t count_critical = 0;
    size_t count_high = 0;
    size_t count_medium = 0;
    size_t count_low = 0;
    size_t count_info = 0;

    size_t count_confirmed = 0;
    size_t count_patch_patterns = 0;
    size_t count_debugger_artifacts = 0;
    size_t count_binary_mods = 0;
    size_t count_memory_mods = 0;

    std::vector<std::string> summary_notes;
    bool is_incomplete = false;
    std::string error_message;
};

struct ForensicsAnalysisOptions
{
    bool analyze_pe_headers = true;
    bool analyze_patch_patterns = true;
    bool analyze_debugger_artifacts = true;
    bool analyze_memory_vs_disk = true;
    bool analyze_overlay = true;
    bool analyze_code_caves = true;
    size_t max_findings = 5000;
};

// Signature database accessor
const std::vector<DebuggerArtifactSignature>& get_debugger_signature_database();

// Main analysis functions
bool analyze_binary_forensics_file(
    const std::string &disk_file_path,
    const std::vector<uint8_t> &file_bytes,
    ForensicsReport &out_report,
    const ForensicsAnalysisOptions &options = ForensicsAnalysisOptions(),
    std::function<void(float, const std::string&)> progress_cb = nullptr,
    std::atomic<bool> *abort_flag = nullptr);

bool analyze_binary_forensics_process(
    DWORD pid,
    const std::string &disk_file_path,
    uintptr_t live_base_address,
    ForensicsReport &out_report,
    const ForensicsAnalysisOptions &options = ForensicsAnalysisOptions(),
    std::function<void(float, const std::string&)> progress_cb = nullptr,
    std::atomic<bool> *abort_flag = nullptr);

// JSON export & timeline integration
std::string export_forensics_json(const ForensicsReport &report, bool pretty = true);
bool record_forensics_to_timeline(TimelineManager &tm, const ForensicsReport &report);

// Utility helpers for PE Checksum, Disassembly, and File I/O
uint32_t calculate_pe_checksum(const uint8_t *data, size_t size, uint32_t checksum_header_offset);
std::string simple_disassemble_x86_x64(const uint8_t *code, size_t len, uintptr_t base_va, bool is_64bit);
bool read_binary_file(const std::string &path, std::vector<uint8_t> &out_bytes);

} // namespace core
