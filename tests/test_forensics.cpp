// tests/test_forensics.cpp
// Unit and Synthetic Tests for Deadeye Binary Modification Forensics & Patch Analysis

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "core/forensics.hpp"
#include "core/util.hpp"
#include "core/timeline.hpp"

#include <cassert>
#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <memory>
#include <windows.h>

namespace {

static uint32_t align_up(uint32_t val, uint32_t align)
{
    if (align == 0) return val;
    uint32_t rem = val % align;
    return (rem == 0) ? val : (val + (align - rem));
}

// Builds a clean, valid 64-bit PE buffer in memory
std::vector<uint8_t> build_synthetic_pe(
    uint32_t timestamp = 1700000000,
    bool update_checksum = true,
    bool make_text_writable = false,
    bool add_patch_section = false,
    size_t append_overlay_bytes = 0,
    const std::vector<uint8_t> &custom_text_bytes = {})
{
    const uint32_t section_align = 0x1000;
    const uint32_t file_align = 0x200;
    const uint32_t header_size = 0x400;

    std::vector<uint8_t> text_raw(file_align, 0x00);
    // Standard x64 code: push rbx; sub rsp, 20h; xor eax, eax; add rsp, 20h; pop rbx; ret
    const uint8_t standard_code[] = {
        0x40, 0x53,                         // push rbx
        0x48, 0x83, 0xEC, 0x20,             // sub rsp, 20h
        0x31, 0xC0,                         // xor eax, eax
        0x48, 0x83, 0xC4, 0x20,             // add rsp, 20h
        0x5B,                               // pop rbx
        0xC3                                // ret
    };
    for (size_t off = 0; off + sizeof(standard_code) <= 0x80; off += sizeof(standard_code))
    {
        std::memcpy(text_raw.data() + off, standard_code, sizeof(standard_code));
    }

    if (!custom_text_bytes.empty())
    {
        size_t copy_sz = std::min(custom_text_bytes.size(), text_raw.size());
        std::memcpy(text_raw.data(), custom_text_bytes.data(), copy_sz);
    }

    std::vector<uint8_t> data_raw(file_align, 0);
    const char *sample_str = "DeadeyeForensicsSampleString";
    std::memcpy(data_raw.data(), sample_str, std::strlen(sample_str) + 1);

    std::vector<uint8_t> patch_sec_raw;
    if (add_patch_section)
    {
        patch_sec_raw.assign(file_align, 0x90);
        patch_sec_raw[0] = 0xC3;
    }

    uint16_t num_sections = add_patch_section ? 3 : 2;

    uint32_t rva_text = 0x1000;
    uint32_t raw_text_off = header_size;

    uint32_t rva_data = rva_text + align_up(static_cast<uint32_t>(text_raw.size()), section_align);
    uint32_t raw_data_off = raw_text_off + static_cast<uint32_t>(text_raw.size());

    uint32_t rva_patch = rva_data + align_up(static_cast<uint32_t>(data_raw.size()), section_align);
    uint32_t raw_patch_off = raw_data_off + static_cast<uint32_t>(data_raw.size());

    uint32_t size_of_image = add_patch_section
        ? (rva_patch + align_up(static_cast<uint32_t>(patch_sec_raw.size()), section_align))
        : (rva_data + align_up(static_cast<uint32_t>(data_raw.size()), section_align));

    size_t total_file_size = header_size + text_raw.size() + data_raw.size() + (add_patch_section ? patch_sec_raw.size() : 0);
    std::vector<uint8_t> pe_buf(total_file_size + append_overlay_bytes, 0);

    // DOS Header
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe_buf.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE; // "MZ"
    dos->e_lfanew = 0x80;

    // NT Signature
    size_t pe_sig_off = 0x80;
    *reinterpret_cast<uint32_t*>(pe_buf.data() + pe_sig_off) = IMAGE_NT_SIGNATURE;

    // File Header
    auto *file_hdr = reinterpret_cast<IMAGE_FILE_HEADER*>(pe_buf.data() + pe_sig_off + 4);
    file_hdr->Machine = IMAGE_FILE_MACHINE_AMD64;
    file_hdr->NumberOfSections = num_sections;
    file_hdr->TimeDateStamp = timestamp;
    file_hdr->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    file_hdr->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;

    // Optional Header
    size_t opt_off = pe_sig_off + 4 + sizeof(IMAGE_FILE_HEADER);
    auto *opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64*>(pe_buf.data() + opt_off);
    opt->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    opt->MajorLinkerVersion = 14;
    opt->MinorLinkerVersion = 0;
    opt->SizeOfCode = static_cast<uint32_t>(text_raw.size());
    opt->SizeOfInitializedData = static_cast<uint32_t>(data_raw.size());
    opt->AddressOfEntryPoint = rva_text;
    opt->BaseOfCode = rva_text;
    opt->ImageBase = 0x140000000ULL;
    opt->SectionAlignment = section_align;
    opt->FileAlignment = file_align;
    opt->MajorOperatingSystemVersion = 6;
    opt->MinorOperatingSystemVersion = 0;
    opt->MajorSubsystemVersion = 6;
    opt->MinorSubsystemVersion = 0;
    opt->SizeOfImage = size_of_image;
    opt->SizeOfHeaders = header_size;
    opt->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    opt->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    // Section Headers
    size_t sec_hdr_off = opt_off + sizeof(IMAGE_OPTIONAL_HEADER64);
    auto *sec_text = reinterpret_cast<IMAGE_SECTION_HEADER*>(pe_buf.data() + sec_hdr_off);
    std::memcpy(sec_text->Name, ".text\0\0\0", 8);
    sec_text->Misc.VirtualSize = 0x80;
    sec_text->VirtualAddress = rva_text;
    sec_text->SizeOfRawData = static_cast<uint32_t>(text_raw.size());
    sec_text->PointerToRawData = raw_text_off;
    sec_text->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    if (make_text_writable)
    {
        sec_text->Characteristics |= IMAGE_SCN_MEM_WRITE;
    }

    auto *sec_data = reinterpret_cast<IMAGE_SECTION_HEADER*>(pe_buf.data() + sec_hdr_off + sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(sec_data->Name, ".data\0\0\0", 8);
    sec_data->Misc.VirtualSize = static_cast<uint32_t>(data_raw.size());
    sec_data->VirtualAddress = rva_data;
    sec_data->SizeOfRawData = static_cast<uint32_t>(data_raw.size());
    sec_data->PointerToRawData = raw_data_off;
    sec_data->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    if (add_patch_section)
    {
        auto *sec_patch = reinterpret_cast<IMAGE_SECTION_HEADER*>(pe_buf.data() + sec_hdr_off + 2 * sizeof(IMAGE_SECTION_HEADER));
        std::memcpy(sec_patch->Name, ".patch\0\0", 8);
        sec_patch->Misc.VirtualSize = static_cast<uint32_t>(patch_sec_raw.size());
        sec_patch->VirtualAddress = rva_patch;
        sec_patch->SizeOfRawData = static_cast<uint32_t>(patch_sec_raw.size());
        sec_patch->PointerToRawData = raw_patch_off;
        sec_patch->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    }

    // Copy section raw data
    std::memcpy(pe_buf.data() + raw_text_off, text_raw.data(), text_raw.size());
    std::memcpy(pe_buf.data() + raw_data_off, data_raw.data(), data_raw.size());
    if (add_patch_section)
    {
        std::memcpy(pe_buf.data() + raw_patch_off, patch_sec_raw.data(), patch_sec_raw.size());
    }

    // Append overlay if requested
    if (append_overlay_bytes > 0)
    {
        uint8_t *overlay_ptr = pe_buf.data() + total_file_size;
        for (size_t i = 0; i < append_overlay_bytes; ++i)
        {
            overlay_ptr[i] = static_cast<uint8_t>((i * 17 + 0x42) & 0xFF);
        }
    }

    // Update PE checksum
    uint32_t chk_offset = static_cast<uint32_t>(opt_off + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum));
    if (update_checksum)
    {
        opt->CheckSum = core::calculate_pe_checksum(pe_buf.data(), pe_buf.size(), chk_offset);
    }
    else
    {
        opt->CheckSum = 0x1337BEEF; // Deliberate mismatch
    }

    return pe_buf;
}

} // anonymous namespace

// ============================================================================
// Test 1: Untouched PE Baseline
// ============================================================================

void test_untouched_pe_baseline()
{
    std::cout << "[*] Testing untouched PE baseline binary..." << std::endl;
    auto pe_bytes = build_synthetic_pe(1700000000, true, false, false, 0);

    core::ForensicsReport report;
    bool ok = core::analyze_binary_forensics_file("C:\\test\\untouched.exe", pe_bytes, report);
    assert(ok);
    assert(report.checksum_matched);
    assert(report.count_critical == 0);
    assert(report.count_high == 0);
    assert(report.overlay_size == 0);
    assert(report.architecture == "x64");
    assert(report.section_count == 2);

    std::cout << "  [+] Untouched PE baseline verified with zero Critical/High findings." << std::endl;
}

// ============================================================================
// Test 2: PE Checksum Inconsistency
// ============================================================================

void test_pe_checksum_anomaly()
{
    std::cout << "[*] Testing PE checksum mismatch anomaly..." << std::endl;
    auto pe_bytes = build_synthetic_pe(1700000000, false, false, false, 0);

    core::ForensicsReport report;
    bool ok = core::analyze_binary_forensics_file("C:\\test\\bad_checksum.exe", pe_bytes, report);
    assert(ok);
    assert(!report.checksum_matched);

    bool found_checksum_finding = false;
    for (const auto &f : report.findings)
    {
        if (f.title.find("Checksum") != std::string::npos)
        {
            found_checksum_finding = true;
            assert(f.confidence == core::ForensicsConfidence::Confirmed);
            assert(f.category == core::ForensicsCategory::BinaryModification);
        }
    }
    assert(found_checksum_finding);
    std::cout << "  [+] Inconsistent PE checksum correctly detected with Confirmed confidence." << std::endl;
}

// ============================================================================
// Test 3: Timestamp Anomalies
// ============================================================================

void test_pe_timestamp_anomalies()
{
    std::cout << "[*] Testing PE timestamp anomalies..." << std::endl;

    // 1. Zeroed timestamp
    {
        auto pe_bytes = build_synthetic_pe(0, true, false, false, 0);
        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\zero_ts.exe", pe_bytes, report));

        bool found_zero_ts = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("Zeroed PE Timestamp") != std::string::npos)
            {
                found_zero_ts = true;
                assert(f.confidence == core::ForensicsConfidence::Confirmed);
            }
        }
        assert(found_zero_ts);
    }

    // 2. Future timestamp (timestomping)
    {
        uint32_t future_ts = static_cast<uint32_t>(std::time(nullptr) + 86400 * 365); // 1 year in future
        auto pe_bytes = build_synthetic_pe(future_ts, true, false, false, 0);
        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\future_ts.exe", pe_bytes, report));

        bool found_future_ts = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("Future PE Timestamp") != std::string::npos)
            {
                found_future_ts = true;
                assert(f.confidence == core::ForensicsConfidence::High);
            }
        }
        assert(found_future_ts);
    }

    // 3. Known Delphi Borland static stamp (0x2A425E19)
    {
        auto pe_bytes = build_synthetic_pe(0x2A425E19, true, false, false, 0);
        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\delphi.exe", pe_bytes, report));

        bool found_delphi = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("Borland/Delphi") != std::string::npos)
            {
                found_delphi = true;
                assert(f.severity == core::ForensicsSeverity::Informational);
            }
        }
        assert(found_delphi);
    }

    std::cout << "  [+] Zeroed, future, and known static timestamps correctly classified." << std::endl;
}

// ============================================================================
// Test 4: Section Permission & Injected Section Anomalies
// ============================================================================

void test_section_anomalies()
{
    std::cout << "[*] Testing section permission (W+X) and injected patch sections..." << std::endl;

    // 1. Writable + Executable section
    {
        auto pe_bytes = build_synthetic_pe(1700000000, true, true, false, 0);
        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\rwx.exe", pe_bytes, report));

        bool found_rwx = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("Writable & Executable") != std::string::npos)
            {
                found_rwx = true;
                assert(f.severity == core::ForensicsSeverity::High);
            }
        }
        assert(found_rwx);
    }

    // 2. Injected .patch section
    {
        auto pe_bytes = build_synthetic_pe(1700000000, true, false, true, 0);
        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\patched_sec.exe", pe_bytes, report));

        bool found_patch_sec = false;
        bool found_multiple_exec = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("Known Binary Patch") != std::string::npos)
            {
                found_patch_sec = true;
                assert(f.confidence == core::ForensicsConfidence::Confirmed);
            }
            if (f.title.find("Multiple Executable Sections") != std::string::npos)
            {
                found_multiple_exec = true;
            }
        }
        assert(found_patch_sec);
        assert(found_multiple_exec);
    }

    std::cout << "  [+] W+X permissions and injected .patch sections correctly flagged." << std::endl;
}

// ============================================================================
// Test 5: Overlay Data Detection
// ============================================================================

void test_overlay_detection()
{
    std::cout << "[*] Testing appended overlay data detection..." << std::endl;
    const size_t overlay_sz = 1024;
    auto pe_bytes = build_synthetic_pe(1700000000, true, false, false, overlay_sz);

    core::ForensicsReport report;
    assert(core::analyze_binary_forensics_file("C:\\test\\overlay.exe", pe_bytes, report));

    assert(report.overlay_size == overlay_sz);
    bool found_overlay = false;
    for (const auto &f : report.findings)
    {
        if (f.title.find("Overlay Data") != std::string::npos)
        {
            found_overlay = true;
            assert(f.confidence == core::ForensicsConfidence::Confirmed);
        }
    }
    assert(found_overlay);
    std::cout << "  [+] Appended overlay of " << overlay_sz << " bytes detected and measured." << std::endl;
}

// ============================================================================
// Test 6: Code Caves / Slack Space Analysis
// ============================================================================

void test_code_cave_slack_space()
{
    std::cout << "[*] Testing code cave / slack space analysis..." << std::endl;
    // Build PE with slack space containing code cave bytes
    auto pe_bytes = build_synthetic_pe(1700000000, true, false, false, 0);

    // In .text, VirtualSize = 0x80 while SizeOfRawData = 0x200 (512 bytes)
    // Populate slack space (offset 0x480) with non-zero bytes (e.g. hook stub)
    size_t slack_off = 0x400 + 0x80;
    for (size_t i = 0; i < 32; ++i)
    {
        pe_bytes[slack_off + i] = 0x90; // NOP stub in slack
    }
    pe_bytes[slack_off + 32] = 0xC3; // ret

    core::ForensicsReport report;
    assert(core::analyze_binary_forensics_file("C:\\test\\codecave.exe", pe_bytes, report));

    bool found_cave = false;
    for (const auto &f : report.findings)
    {
        if (f.title.find("Code Cave Candidate") != std::string::npos)
        {
            found_cave = true;
            assert(f.category == core::ForensicsCategory::PeStructuralAnomaly);
        }
    }
    assert(found_cave);
    std::cout << "  [+] Non-zero code cave in executable slack space successfully detected." << std::endl;
}

// ============================================================================
// Test 7: Patch Pattern Analysis (NOPs, INT3, Forced Returns, EB 00)
// ============================================================================

void test_patch_patterns()
{
    std::cout << "[*] Testing instruction-aware patch pattern scanner..." << std::endl;

    // 1. NOP Sequence (12 NOPs replacing a conditional check)
    {
        std::vector<uint8_t> patch_code = {
            0x48, 0x85, 0xC0,                         // test rax, rax
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 8 NOPs
            0x90, 0x90, 0x90, 0x90, 0x90,
            0xC3                                      // ret
        };
        auto pe_bytes = build_synthetic_pe(1700000000, true, false, false, 0, patch_code);

        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\nop_patch.exe", pe_bytes, report));

        bool found_nop = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("NOP Sequence") != std::string::npos)
            {
                found_nop = true;
                assert(f.category == core::ForensicsCategory::PatchPattern);
                assert(!f.disassembly.empty());
            }
        }
        assert(found_nop);
    }

    // 2. Zero-Displacement Short Jump (EB 00)
    {
        std::vector<uint8_t> patch_code = {
            0x48, 0x85, 0xC0, // test rax, rax
            0xEB, 0x00,       // jmp short +0 (EB 00 patch)
            0xC3              // ret
        };
        auto pe_bytes = build_synthetic_pe(1700000000, true, false, false, 0, patch_code);

        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\eb00_patch.exe", pe_bytes, report));

        bool found_eb00 = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("EB 00 Patch") != std::string::npos)
            {
                found_eb00 = true;
                assert(f.severity == core::ForensicsSeverity::High);
                assert(f.confidence == core::ForensicsConfidence::High);
            }
        }
        assert(found_eb00);
    }

    // 3. Forced Success Return (B8 01 00 00 00 C3)
    {
        std::vector<uint8_t> patch_code = {
            0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xC3                          // ret
        };
        auto pe_bytes = build_synthetic_pe(1700000000, true, false, false, 0, patch_code);

        core::ForensicsReport report;
        assert(core::analyze_binary_forensics_file("C:\\test\\forced_ret.exe", pe_bytes, report));

        bool found_ret_override = false;
        for (const auto &f : report.findings)
        {
            if (f.title.find("Forced Success Return") != std::string::npos)
            {
                found_ret_override = true;
                assert(f.severity == core::ForensicsSeverity::High);
            }
        }
        assert(found_ret_override);
    }

    std::cout << "  [+] NOP sequences, EB 00 jumps, and forced return overrides identified." << std::endl;
}

// ============================================================================
// Test 8: Debugger and Tool Fingerprinting
// ============================================================================

void test_debugger_tool_fingerprinting()
{
    std::cout << "[*] Testing debugger and tool fingerprint database..." << std::endl;

    // Verify signature database is populated and contains documented entries
    const auto &db = core::get_debugger_signature_database();
    assert(db.size() >= 10);

    bool has_x64dbg = false, has_olly = false, has_windbg = false, has_ida = false, has_ghidra = false;
    for (const auto &sig : db)
    {
        if (sig.tool_name.find("x64dbg") != std::string::npos) has_x64dbg = true;
        if (sig.tool_name.find("OllyDbg") != std::string::npos) has_olly = true;
        if (sig.tool_name.find("WinDbg") != std::string::npos) has_windbg = true;
        if (sig.tool_name.find("IDA Pro") != std::string::npos) has_ida = true;
        if (sig.tool_name.find("Ghidra") != std::string::npos) has_ghidra = true;
    }
    assert(has_x64dbg && has_olly && has_windbg && has_ida && has_ghidra);

    // Test binary with embedded x64dbg and ScyllaHide artifacts
    auto pe_bytes = build_synthetic_pe(1700000000, true, false, false, 0);
    // Embed strings into .data section (offset 0x600)
    const char *db_str = "C:\\Projects\\target.dd64\0ScyllaHide HookPEB active\0";
    std::memcpy(pe_bytes.data() + 0x600, db_str, 50);

    core::ForensicsReport report;
    assert(core::analyze_binary_forensics_file("C:\\test\\tool_artifacts.exe", pe_bytes, report));

    bool found_dd64 = false;
    bool found_scylla_hide = false;
    for (const auto &f : report.findings)
    {
        if (f.title.find(".dd64") != std::string::npos)
        {
            found_dd64 = true;
            assert(f.tool_attribution == "x64dbg");
            assert(f.confidence == core::ForensicsConfidence::Confirmed);
        }
        if (f.title.find("ScyllaHide") != std::string::npos)
        {
            found_scylla_hide = true;
            assert(f.tool_attribution == "ScyllaHide");
        }
    }
    assert(found_dd64);
    assert(found_scylla_hide);

    std::cout << "  [+] Tool database and x64dbg/ScyllaHide artifacts verified." << std::endl;
}

// ============================================================================
// Test 9: JSON Export and Timeline Integration
// ============================================================================

void test_json_and_timeline_integration()
{
    std::cout << "[*] Testing forensics JSON export and timeline recording..." << std::endl;
    auto pe_bytes = build_synthetic_pe(1700000000, false, true, true, 512);

    core::ForensicsReport report;
    assert(core::analyze_binary_forensics_file("C:\\test\\report_test.exe", pe_bytes, report));

    std::string json = core::export_forensics_json(report, true);
    assert(!json.empty());
    assert(json.find("\"target_name\"") != std::string::npos);
    assert(json.find("\"findings\"") != std::string::npos);
    assert(json.find("\"total_findings\"") != std::string::npos);
    assert(json.find("\"checksum_matched\": false") != std::string::npos);

    core::TimelineManager tm(100);
    bool recorded = core::record_forensics_to_timeline(tm, report);
    assert(recorded);
    assert(tm.count() > 0);

    std::cout << "  [+] Forensics JSON export and Timeline integration verified." << std::endl;
}

// ============================================================================
// Main Test Runner
// ============================================================================

int main()
{
    std::cout << "======================================================" << std::endl;
    std::cout << "   Deadeye Binary Modification Forensics Test Suite   " << std::endl;
    std::cout << "======================================================" << std::endl;

    test_untouched_pe_baseline();
    test_pe_checksum_anomaly();
    test_pe_timestamp_anomalies();
    test_section_anomalies();
    test_overlay_detection();
    test_code_cave_slack_space();
    test_patch_patterns();
    test_debugger_tool_fingerprinting();
    test_json_and_timeline_integration();

    std::cout << "======================================================" << std::endl;
    std::cout << "   ALL 9 BINARY MODIFICATION FORENSICS TESTS PASSED!  " << std::endl;
    std::cout << "======================================================" << std::endl;

#ifdef _WIN32
    DWORD pids[2];
    if (GetConsoleProcessList(pids, 2) <= 1)
    {
        std::cout << "\nPress Enter to exit..." << std::endl;
        std::cin.get();
    }
#endif
    return 0;
}
