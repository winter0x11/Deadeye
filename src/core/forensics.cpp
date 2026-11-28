// src/core/forensics.cpp
// Deadeye Binary Modification Forensics & Patch Pattern Analysis Implementation

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "core/forensics.hpp"
#include "core/pe_integrity.hpp"
#include "core/util.hpp"
#include "core/live_source.hpp"
#include "core/pe_source.hpp"

#include <fstream>
#include <cmath>
#include <cstring>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <ctime>
#include <cctype>

namespace core {

bool read_binary_file(const std::string &path, std::vector<uint8_t> &out_bytes)
{
    out_bytes.clear();
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open()) return false;
    std::streamsize size = file.tellg();
    if (size <= 0) return false;
    file.seekg(0, std::ios::beg);
    out_bytes.resize(static_cast<size_t>(size));
    if (!file.read(reinterpret_cast<char*>(out_bytes.data()), size))
    {
        out_bytes.clear();
        return false;
    }
    return true;
}

std::string forensics_category_to_string(ForensicsCategory cat)
{
    switch (cat)
    {
    case ForensicsCategory::BinaryModification: return "Binary Modification";
    case ForensicsCategory::PatchPattern:        return "Patch Pattern";
    case ForensicsCategory::DebuggerArtifact:    return "Debugger Artifact";
    case ForensicsCategory::MemoryModification:  return "Memory Modification";
    case ForensicsCategory::InlineHook:          return "Inline Hook";
    case ForensicsCategory::PeStructuralAnomaly: return "PE Structural Anomaly";
    }
    return "Unknown";
}

std::string forensics_severity_to_string(ForensicsSeverity sev)
{
    switch (sev)
    {
    case ForensicsSeverity::Critical:      return "CRIT";
    case ForensicsSeverity::High:          return "HIGH";
    case ForensicsSeverity::Medium:        return "MED";
    case ForensicsSeverity::Low:           return "LOW";
    case ForensicsSeverity::Informational: return "INFO";
    }
    return "INFO";
}

std::string forensics_confidence_to_string(ForensicsConfidence conf)
{
    switch (conf)
    {
    case ForensicsConfidence::Confirmed: return "Confirmed";
    case ForensicsConfidence::High:      return "High";
    case ForensicsConfidence::Medium:    return "Medium";
    case ForensicsConfidence::Low:       return "Low";
    }
    return "Low";
}

// ============================================================================
// 1. Signature Database for Debugger & Tool Fingerprinting
// ============================================================================

const std::vector<DebuggerArtifactSignature>& get_debugger_signature_database()
{
    static const std::vector<DebuggerArtifactSignature> kSignatures = {
        // x64dbg / x32dbg
        {
            "x64dbg / x32dbg",
            "x64dbg database reference (.dd64/.dd32)",
            "SIG_X64DBG_DB_REF",
            "PE x86/x64, Memory",
            "x64dbg project documentation & database format",
            "Reference may appear as strings or symbols if debugger saved comments",
            ForensicsConfidence::Confirmed
        },
        {
            "x64dbg / x32dbg",
            "x64dbg 1337 patch table format indicator",
            "SIG_X64DBG_1337_PATCH",
            "PE x86/x64, Text Files",
            "x64dbg patch exporter specification (.1337 files)",
            "Only present when patch files are embedded or bundled",
            ForensicsConfidence::Confirmed
        },
        {
            "Scylla / x64dbg",
            "Scylla IAT dumper reconstructor section (.scylla)",
            "SIG_SCYLLA_SECTION",
            "PE x86/x64",
            "Scylla IAT Reconstruction Engine v0.9+",
            "Section is explicitly injected during IAT rebuilds from memory",
            ForensicsConfidence::Confirmed
        },
        {
            "ScyllaHide",
            "ScyllaHide anti-anti-debug hooking artifact",
            "SIG_SCYLLAHIDE_HOOK",
            "Memory, PE x86/x64",
            "ScyllaHide repository documentation & HookPEB implementation",
            "Appears when target process is dumped while ScyllaHide was active",
            ForensicsConfidence::High
        },
        {
            "TitanEngine",
            "TitanEngine debugger core reference",
            "SIG_TITANENGINE_REF",
            "PE x86/x64, Memory",
            "TitanEngine debugger library documentation",
            "Import or string reference indicating TitanEngine unpacking stub",
            ForensicsConfidence::High
        },

        // OllyDbg
        {
            "OllyDbg",
            "OllyDbg module session database (.udd)",
            "SIG_OLLYDBG_UDD_REF",
            "PE x86, Memory",
            "OllyDbg 1.10 / 2.01 specification",
            "Found in unpacked stubs or debugged binaries preserving Olly paths",
            ForensicsConfidence::Confirmed
        },
        {
            "OllyDbg",
            "OllyDbg breakpoint boundary padding artifact",
            "SIG_OLLYDBG_BP_PAD",
            "PE x86, Memory",
            "OllyDbg INT3 instruction management documentation",
            "Requires accompanying INT3 pattern matching non-standard alignment",
            ForensicsConfidence::Medium
        },
        {
            "OllyDbg",
            "Olly Advanced plugin signature",
            "SIG_OLLYADVANCED_REF",
            "PE x86",
            "Olly Advanced plugin documentation",
            "Identifies binaries patched or dumped using Olly Advanced plugins",
            ForensicsConfidence::Confirmed
        },

        // WinDbg
        {
            "WinDbg",
            "Programmatic software break stub (cd 03)",
            "SIG_WINDBG_BREAK_STUB",
            "PE x86/x64, Memory",
            "Microsoft WinDbg & Windows Kernel Debugger specification",
            "CD 03 is a 2-byte explicit INT 3 opcode distinct from 0xCC",
            ForensicsConfidence::High
        },
        {
            "WinDbg",
            "Microsoft Crash / Memory Dump header (MDMP)",
            "SIG_WINDBG_MINIDUMP",
            "PE Overlay, Dump Files",
            "Microsoft DbgHelp minidump format",
            "Present if a minidump is concatenated or embedded as an overlay",
            ForensicsConfidence::Confirmed
        },

        // IDA Pro
        {
            "IDA Pro",
            "IDA Pro database reference (.idb / .i64)",
            "SIG_IDA_DB_REF",
            "PE x86/x64, Memory",
            "Hex-Rays IDA Pro database specification",
            "Occurs when strings or PDB paths reference an IDA database directory",
            ForensicsConfidence::Confirmed
        },
        {
            "IDA Pro",
            "IDA Pro binary patch signature / comment",
            "SIG_IDA_PATCH_MARKER",
            "PE x86/x64",
            "Hex-Rays IDA binary diff and patch engine",
            "Found in binaries modified using IDA Edit -> Patch program feature",
            ForensicsConfidence::Confirmed
        },
        {
            "IDA Pro",
            "Hex-Rays Lumina / Decompiler signature metadata",
            "SIG_HEXRAYS_LUMINA",
            "PE x86/x64, Memory",
            "Hex-Rays Lumina server protocol documentation",
            "Lumina and FLIRT pattern signatures embedded into executable data",
            ForensicsConfidence::High
        },

        // Ghidra
        {
            "Ghidra",
            "Ghidra project repository reference (.gpr / .rep)",
            "SIG_GHIDRA_PROJECT_REF",
            "PE x86/x64, Memory",
            "NSA Ghidra framework specification",
            "Appears in project paths or export comments from Ghidra",
            ForensicsConfidence::Confirmed
        },
        {
            "Ghidra",
            "Ghidra decompiler / script artifact",
            "SIG_GHIDRA_DECOMP_MARKER",
            "PE x86/x64",
            "Ghidra export module documentation",
            "Emitted by Ghidra export scripts or binary patch plugins",
            ForensicsConfidence::High
        },

        // PE Tools & Editors
        {
            "CFF Explorer",
            "CFF Explorer section addition (.cff)",
            "SIG_CFF_EXPLORER_SECTION",
            "PE x86/x64",
            "N-TCore CFF Explorer specification",
            "Distinct section name appended by CFF Explorer Section Editor",
            ForensicsConfidence::Confirmed
        },
        {
            "LordPE",
            "LordPE section rebuild signature (.lordpe)",
            "SIG_LORDPE_SECTION",
            "PE x86",
            "LordPE documentation & PE rebuild engine",
            "Created when dumping or appending sections with LordPE",
            ForensicsConfidence::Confirmed
        },
        {
            "PE-bear",
            "PE-bear project / artifact reference",
            "SIG_PEBEAR_REF",
            "PE x86/x64",
            "hasherezade PE-bear project documentation",
            "Appears in metadata or project comments saved alongside binaries",
            ForensicsConfidence::High
        }
    };
    return kSignatures;
}

// ============================================================================
// 2. PE Checksum Calculation
// ============================================================================

uint32_t calculate_pe_checksum(const uint8_t *data, size_t size, uint32_t checksum_header_offset)
{
    if (!data || size == 0) return 0;

    uint64_t checksum = 0;
    const size_t word_count = size / 2;
    const uint16_t *words = reinterpret_cast<const uint16_t*>(data);

    for (size_t i = 0; i < word_count; ++i)
    {
        // Skip the 4-byte CheckSum field in the OptionalHeader
        size_t byte_off = i * 2;
        if (byte_off >= checksum_header_offset && byte_off < checksum_header_offset + 4)
        {
            continue;
        }

        checksum += words[i];
        if (checksum > 0xFFFFFFFFULL)
        {
            checksum = (checksum & 0xFFFFFFFFULL) + (checksum >> 32);
        }
    }

    // Handle trailing odd byte if any
    if (size % 2 != 0)
    {
        size_t byte_off = size - 1;
        if (!(byte_off >= checksum_header_offset && byte_off < checksum_header_offset + 4))
        {
            checksum += data[byte_off];
            if (checksum > 0xFFFFFFFFULL)
            {
                checksum = (checksum & 0xFFFFFFFFULL) + (checksum >> 32);
            }
        }
    }

    // Fold 32-bit checksum to 16 bits
    checksum = (checksum & 0xFFFFULL) + (checksum >> 16);
    checksum = (checksum & 0xFFFFULL) + (checksum >> 16);

    // Add file size
    uint32_t final_checksum = static_cast<uint32_t>(checksum & 0xFFFFULL) + static_cast<uint32_t>(size);
    return final_checksum;
}

// ============================================================================
// 3. Instruction-Aware Disassembly Helper (x86 & x64)
// ============================================================================

std::string simple_disassemble_x86_x64(const uint8_t *code, size_t len, uintptr_t base_va, bool is_64bit)
{
    (void)is_64bit;
    if (!code || len == 0) return "<empty>";

    std::ostringstream ss;
    size_t off = 0;
    size_t instr_count = 0;

    while (off < len && instr_count < 8)
    {
        uintptr_t cur_va = base_va + off;
        uint8_t b0 = code[off];
        size_t instr_len = 1;
        std::string mnemonic;

        // Check Multi-byte NOPs: 0F 1F ...
        if (b0 == 0x0F && off + 1 < len && code[off + 1] == 0x1F)
        {
            if (off + 2 < len && code[off + 2] == 0x00) { instr_len = 3; mnemonic = "NOP DWORD [RAX]"; }
            else if (off + 3 < len && code[off + 2] == 0x40 && code[off + 3] == 0x00) { instr_len = 4; mnemonic = "NOP DWORD [RAX+0]"; }
            else if (off + 4 < len && code[off + 2] == 0x44 && code[off + 3] == 0x00 && code[off + 4] == 0x00) { instr_len = 5; mnemonic = "NOP DWORD [RAX+RAX*1+0]"; }
            else { instr_len = 3; mnemonic = "NOP (multi-byte)"; }
        }
        else if (b0 == 0x66 && off + 2 < len && code[off + 1] == 0x0F && code[off + 2] == 0x1F)
        {
            instr_len = (off + 4 < len && code[off + 3] == 0x44) ? 6 : 4;
            mnemonic = "NOP (6-byte multi-byte)";
        }
        else if (b0 == 0x66 && off + 1 < len && code[off + 1] == 0x90)
        {
            instr_len = 2;
            mnemonic = "NOP (66 90)";
        }
        // Single NOP run
        else if (b0 == 0x90)
        {
            size_t n_nops = 1;
            while (off + n_nops < len && code[off + n_nops] == 0x90) n_nops++;
            instr_len = n_nops;
            mnemonic = "NOP (" + std::to_string(n_nops) + " bytes)";
        }
        // INT3 run
        else if (b0 == 0xCC)
        {
            size_t n_int3 = 1;
            while (off + n_int3 < len && code[off + n_int3] == 0xCC) n_int3++;
            instr_len = n_int3;
            mnemonic = "INT3 (" + std::to_string(n_int3) + " bytes)";
        }
        // CD 03 (explicit INT 3)
        else if (b0 == 0xCD && off + 1 < len && code[off + 1] == 0x03)
        {
            instr_len = 2;
            mnemonic = "INT 3 (CD 03)";
        }
        // RET
        else if (b0 == 0xC3)
        {
            instr_len = 1;
            mnemonic = "RET";
        }
        else if (b0 == 0xC2 && off + 2 < len)
        {
            uint16_t imm = *reinterpret_cast<const uint16_t*>(code + off + 1);
            instr_len = 3;
            mnemonic = "RET 0x" + to_hex_string(imm);
        }
        // Short JMP (EB rel8)
        else if (b0 == 0xEB && off + 1 < len)
        {
            int8_t rel = static_cast<int8_t>(code[off + 1]);
            uintptr_t target = cur_va + 2 + rel;
            instr_len = 2;
            mnemonic = "JMP SHORT 0x" + to_hex_string(target);
        }
        // Near JMP (E9 rel32)
        else if (b0 == 0xE9 && off + 4 < len)
        {
            int32_t rel = *reinterpret_cast<const int32_t*>(code + off + 1);
            uintptr_t target = cur_va + 5 + rel;
            instr_len = 5;
            mnemonic = "JMP 0x" + to_hex_string(target);
        }
        // Near CALL (E8 rel32)
        else if (b0 == 0xE8 && off + 4 < len)
        {
            int32_t rel = *reinterpret_cast<const int32_t*>(code + off + 1);
            uintptr_t target = cur_va + 5 + rel;
            instr_len = 5;
            mnemonic = "CALL 0x" + to_hex_string(target);
        }
        // Conditional jumps rel8: 70..7F
        else if (b0 >= 0x70 && b0 <= 0x7F && off + 1 < len)
        {
            static const char *kCondNames[] = {
                "JO", "JNO", "JB", "JAE", "JE", "JNE", "JBE", "JA",
                "JS", "JNS", "JP", "JNP", "JL", "JGE", "JLE", "JG"
            };
            int8_t rel = static_cast<int8_t>(code[off + 1]);
            uintptr_t target = cur_va + 2 + rel;
            instr_len = 2;
            mnemonic = std::string(kCondNames[b0 - 0x70]) + " SHORT 0x" + to_hex_string(target);
        }
        // Conditional jumps rel32: 0F 80..0F 8F
        else if (b0 == 0x0F && off + 5 < len && code[off + 1] >= 0x80 && code[off + 1] <= 0x8F)
        {
            static const char *kCondNames[] = {
                "JO", "JNO", "JB", "JAE", "JE", "JNE", "JBE", "JA",
                "JS", "JNS", "JP", "JNP", "JL", "JGE", "JLE", "JG"
            };
            int32_t rel = *reinterpret_cast<const int32_t*>(code + off + 2);
            uintptr_t target = cur_va + 6 + rel;
            instr_len = 6;
            mnemonic = std::string(kCondNames[code[off + 1] - 0x80]) + " 0x" + to_hex_string(target);
        }
        // XOR EAX, EAX / XOR RAX, RAX
        else if (b0 == 0x31 && off + 1 < len && code[off + 1] == 0xC0)
        {
            instr_len = 2;
            mnemonic = "XOR EAX, EAX";
        }
        else if (b0 == 0x33 && off + 1 < len && code[off + 1] == 0xC0)
        {
            instr_len = 2;
            mnemonic = "XOR EAX, EAX";
        }
        else if (b0 == 0x48 && off + 2 < len && code[off + 1] == 0x31 && code[off + 2] == 0xC0)
        {
            instr_len = 3;
            mnemonic = "XOR RAX, RAX";
        }
        // MOV EAX, 1 / MOV RAX, 1
        else if (b0 == 0xB8 && off + 4 < len)
        {
            uint32_t imm = *reinterpret_cast<const uint32_t*>(code + off + 1);
            instr_len = 5;
            mnemonic = "MOV EAX, 0x" + to_hex_string(imm);
        }
        else if (b0 == 0xB0 && off + 1 < len)
        {
            instr_len = 2;
            mnemonic = "MOV AL, 0x" + to_hex_string(code[off + 1]);
        }
        // Common x86 / x64 prologue stubs
        else if (b0 == 0x55 && off + 2 < len && code[off + 1] == 0x8B && code[off + 2] == 0xEC)
        {
            instr_len = 3;
            mnemonic = "PUSH EBP; MOV EBP, ESP";
        }
        else if (b0 == 0x55 && off + 2 < len && code[off + 1] == 0x89 && code[off + 2] == 0xE5)
        {
            instr_len = 3;
            mnemonic = "PUSH EBP; MOV EBP, ESP";
        }
        else if (b0 == 0x8B && off + 1 < len && code[off + 1] == 0xFF)
        {
            instr_len = 2;
            mnemonic = "MOV EDI, EDI (hotpatch prologue)";
        }
        else if (b0 == 0x48 && off + 3 < len && code[off + 1] == 0x89 && code[off + 2] == 0x5C && code[off + 3] == 0x24)
        {
            instr_len = 5;
            mnemonic = "MOV [RSP+" + std::to_string(code[off + 4]) + "], RBX";
        }
        else if (b0 == 0x48 && off + 2 < len && code[off + 1] == 0x83 && code[off + 2] == 0xEC)
        {
            instr_len = 4;
            mnemonic = "SUB RSP, 0x" + to_hex_string(code[off + 3]);
        }
        else if (b0 >= 0x50 && b0 <= 0x57)
        {
            static const char *kRegs[] = { "EAX/RAX", "ECX/RCX", "EDX/RDX", "EBX/RBX", "ESP/RSP", "EBP/RBP", "ESI/RSI", "EDI/RDI" };
            instr_len = 1;
            mnemonic = std::string("PUSH ") + kRegs[b0 - 0x50];
        }
        else if (b0 >= 0x58 && b0 <= 0x5F)
        {
            static const char *kRegs[] = { "EAX/RAX", "ECX/RCX", "EDX/RDX", "EBX/RBX", "ESP/RSP", "EBP/RBP", "ESI/RSI", "EDI/RDI" };
            instr_len = 1;
            mnemonic = std::string("POP ") + kRegs[b0 - 0x58];
        }
        else
        {
            instr_len = 1;
            mnemonic = "DB 0x" + to_hex_string(b0);
        }

        // Format line
        char line[128];
        std::string hex_bytes;
        for (size_t b = 0; b < std::min(instr_len, static_cast<size_t>(6)); ++b)
        {
            hex_bytes += to_hex_string(code[off + b]) + " ";
        }
        if (instr_len > 6) hex_bytes += "... ";

        std::snprintf(line, sizeof(line), "0x%08llX: %-18s %s\n",
                      static_cast<unsigned long long>(cur_va), hex_bytes.c_str(), mnemonic.c_str());
        ss << line;

        off += instr_len;
        instr_count++;
    }

    return ss.str();
}

// ============================================================================
// 4. Static PE Binary Modification Analysis
// ============================================================================

static void analyze_pe_headers_and_structure(
    const uint8_t *data,
    size_t size,
    ForensicsReport &report,
    const ForensicsAnalysisOptions &options)
{
    if (size < sizeof(IMAGE_DOS_HEADER))
    {
        report.error_message = "File is too small to contain a valid DOS header";
        report.is_incomplete = true;
        return;
    }

    auto *dos_hdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE)
    {
        report.error_message = "Invalid DOS header signature (missing 'MZ')";
        report.is_incomplete = true;
        return;
    }

    if (dos_hdr->e_lfanew <= 0 || static_cast<size_t>(dos_hdr->e_lfanew) + sizeof(IMAGE_FILE_HEADER) + 4 > size)
    {
        report.error_message = "Invalid e_lfanew pointer or truncated NT header";
        report.is_incomplete = true;
        return;
    }

    size_t pe_sig_offset = static_cast<size_t>(dos_hdr->e_lfanew);
    uint32_t pe_sig = *reinterpret_cast<const uint32_t*>(data + pe_sig_offset);
    if (pe_sig != IMAGE_NT_SIGNATURE)
    {
        report.error_message = "Invalid PE signature (missing 'PE\\0\\0')";
        report.is_incomplete = true;
        return;
    }

    auto *file_hdr = reinterpret_cast<const IMAGE_FILE_HEADER*>(data + pe_sig_offset + 4);
    report.section_count = file_hdr->NumberOfSections;
    report.timestamp = file_hdr->TimeDateStamp;

    // Format human-readable timestamp
    if (file_hdr->TimeDateStamp != 0)
    {
        std::time_t tt = static_cast<std::time_t>(file_hdr->TimeDateStamp);
        std::tm tm_buf;
#if defined(_WIN32)
        gmtime_s(&tm_buf, &tt);
#else
        gmtime_r(&tt, &tm_buf);
#endif
        char t_str[64];
        std::strftime(t_str, sizeof(t_str), "%Y-%m-%d %H:%M:%S UTC", &tm_buf);
        report.timestamp_str = t_str;
    }
    else
    {
        report.timestamp_str = "0 (Zeroed / Stripped)";
    }

    // Timestamp anomalies
    time_t now = std::time(nullptr);
    if (file_hdr->TimeDateStamp == 0)
    {
        ForensicsFinding f;
        f.title = "Zeroed PE Timestamp (Stripped Metadata)";
        f.category = ForensicsCategory::BinaryModification;
        f.severity = ForensicsSeverity::Low;
        f.confidence = ForensicsConfidence::Confirmed;
        f.file_offset = pe_sig_offset + 4 + 4; // TimeDateStamp offset
        f.current_bytes = {0, 0, 0, 0};
        f.technical_explanation = "The PE FileHeader TimeDateStamp is set to zero (1970-01-01 00:00:00 UTC). "
                                  "Standard Microsoft and GCC compilers generate current timestamps; a zero timestamp "
                                  "indicates reproducible builds, anonymized compilation, or deliberate timestomping.";
        f.detection_method = "PE Header Inspection (TimeDateStamp == 0)";
        f.supporting_evidence = "TimeDateStamp = 0x00000000";
        report.findings.push_back(f);
    }
    else if (file_hdr->TimeDateStamp > static_cast<uint32_t>(now + 86400))
    {
        ForensicsFinding f;
        f.title = "Future PE Timestamp (Timestomping Anomaly)";
        f.category = ForensicsCategory::BinaryModification;
        f.severity = ForensicsSeverity::Medium;
        f.confidence = ForensicsConfidence::High;
        f.file_offset = pe_sig_offset + 4 + 4;
        f.technical_explanation = "The PE TimeDateStamp is set to a future date (" + report.timestamp_str + "). "
                                  "This is a common indicator of manual timestomping, anti-forensics timestamp manipulation, "
                                  "or corrupted build environment clock.";
        f.detection_method = "PE Header Inspection (TimeDateStamp > current_time + 24h)";
        f.supporting_evidence = "TimeDateStamp = 0x" + to_hex_string(file_hdr->TimeDateStamp) + " (" + report.timestamp_str + ")";
        report.findings.push_back(f);
    }
    else if (file_hdr->TimeDateStamp == 0x2A425E19) // Delphi 1992 constant
    {
        ForensicsFinding f;
        f.title = "Known Borland/Delphi Static Timestamp (1992-06-19)";
        f.category = ForensicsCategory::BinaryModification;
        f.severity = ForensicsSeverity::Informational;
        f.confidence = ForensicsConfidence::Confirmed;
        f.file_offset = pe_sig_offset + 4 + 4;
        f.technical_explanation = "The PE timestamp matches 0x2A425E19 (1992-06-19 22:22:17), which is the standard "
                                  "hardcoded linker constant produced by Borland Delphi and C++ Builder compilers.";
        f.detection_method = "Known Compiler Signature Database";
        f.supporting_evidence = "TimeDateStamp = 0x2A425E19";
        report.findings.push_back(f);
    }

    size_t opt_offset = pe_sig_offset + 4 + sizeof(IMAGE_FILE_HEADER);
    if (opt_offset >= size || file_hdr->SizeOfOptionalHeader < 2)
    {
        report.error_message = "Missing or truncated OptionalHeader";
        report.is_incomplete = true;
        return;
    }

    uint16_t opt_magic = *reinterpret_cast<const uint16_t*>(data + opt_offset);
    bool is_64bit = (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    report.architecture = is_64bit ? "x64" : "x86";

    uint32_t checksum_header_offset = 0;
    uint32_t entry_point = 0;
    uintptr_t image_base = 0;
    uint32_t section_align = 0;
    uint32_t file_align = 0;
    uint32_t image_size = 0;
    uint32_t size_of_headers = 0;
    uint32_t debug_dir_rva = 0;
    uint32_t debug_dir_size = 0;

    if (is_64bit)
    {
        if (opt_offset + sizeof(IMAGE_OPTIONAL_HEADER64) > size) return;
        auto *opt64 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(data + opt_offset);
        entry_point = opt64->AddressOfEntryPoint;
        image_base = static_cast<uintptr_t>(opt64->ImageBase);
        section_align = opt64->SectionAlignment;
        file_align = opt64->FileAlignment;
        image_size = opt64->SizeOfImage;
        size_of_headers = opt64->SizeOfHeaders;
        report.pe_checksum = opt64->CheckSum;
        checksum_header_offset = static_cast<uint32_t>(opt_offset + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum));

        if (opt64->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG)
        {
            debug_dir_rva = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
            debug_dir_size = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
        }
    }
    else
    {
        if (opt_offset + sizeof(IMAGE_OPTIONAL_HEADER32) > size) return;
        auto *opt32 = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(data + opt_offset);
        entry_point = opt32->AddressOfEntryPoint;
        image_base = static_cast<uintptr_t>(opt32->ImageBase);
        section_align = opt32->SectionAlignment;
        file_align = opt32->FileAlignment;
        image_size = opt32->SizeOfImage;
        size_of_headers = opt32->SizeOfHeaders;
        report.pe_checksum = opt32->CheckSum;
        checksum_header_offset = static_cast<uint32_t>(opt_offset + offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum));

        if (opt32->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG)
        {
            debug_dir_rva = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
            debug_dir_size = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
        }
    }

    report.entry_point_rva = entry_point;
    report.image_base = image_base;
    report.section_alignment = section_align;
    report.file_alignment = file_align;
    report.image_size = image_size;

    // Checksum verification
    report.calculated_checksum = calculate_pe_checksum(data, size, checksum_header_offset);
    report.checksum_matched = (report.pe_checksum == report.calculated_checksum);

    if (report.pe_checksum != 0 && !report.checksum_matched)
    {
        ForensicsFinding f;
        f.title = "PE Checksum Inconsistency (Modified Binary)";
        f.category = ForensicsCategory::BinaryModification;
        f.severity = ForensicsSeverity::Medium;
        f.confidence = ForensicsConfidence::Confirmed;
        f.file_offset = checksum_header_offset;
        f.technical_explanation = "The recorded PE CheckSum (0x" + to_hex_string(report.pe_checksum) +
                                  ") does not match the actual calculated checksum (0x" + to_hex_string(report.calculated_checksum) +
                                  "). While non-driver user-mode EXEs do not mandate checksums for loading, a mismatch "
                                  "in a binary where CheckSum != 0 is conclusive proof that bytes were modified after compilation "
                                  "without recalculating the PE checksum.";
        f.detection_method = "PE Algorithm Verification (OptionalHeader.CheckSum != CalculatedCheckSum)";
        f.supporting_evidence = "Header: 0x" + to_hex_string(report.pe_checksum) + " | Calc: 0x" + to_hex_string(report.calculated_checksum);
        report.findings.push_back(f);
    }

    // Section table analysis
    size_t sec_table_offset = opt_offset + file_hdr->SizeOfOptionalHeader;
    if (sec_table_offset + file_hdr->NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > size)
    {
        report.error_message = "Section table extends beyond file boundary";
        report.is_incomplete = true;
        return;
    }

    const auto *sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(data + sec_table_offset);
    uint32_t max_physical_end = size_of_headers;
    size_t exec_section_count = 0;
    bool ep_found_in_section = false;
    std::string ep_section_name;
    bool ep_in_exec_sec = false;
    bool ep_in_writable_sec = false;

    for (size_t i = 0; i < file_hdr->NumberOfSections; ++i)
    {
        const auto &sec = sections[i];
        char name_buf[9] = {};
        std::memcpy(name_buf, sec.Name, 8);
        std::string sec_name = name_buf;

        uint32_t raw_end = sec.PointerToRawData + sec.SizeOfRawData;
        if (raw_end > max_physical_end && sec.PointerToRawData > 0)
        {
            max_physical_end = raw_end;
        }

        bool is_exec = (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        bool is_write = (sec.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;

        if (is_exec) exec_section_count++;

        // Entry point placement check
        if (entry_point >= sec.VirtualAddress && entry_point < sec.VirtualAddress + std::max(sec.Misc.VirtualSize, sec.SizeOfRawData))
        {
            ep_found_in_section = true;
            ep_section_name = sec_name;
            ep_in_exec_sec = is_exec;
            ep_in_writable_sec = is_write;
        }

        // Section permission anomalies: Writable + Executable (RWX)
        if (is_exec && is_write)
        {
            ForensicsFinding f;
            f.title = "Writable & Executable Section (" + sec_name + ")";
            f.category = ForensicsCategory::PeStructuralAnomaly;
            f.severity = ForensicsSeverity::High;
            f.confidence = ForensicsConfidence::High;
            f.file_offset = sec_table_offset + i * sizeof(IMAGE_SECTION_HEADER) + offsetof(IMAGE_SECTION_HEADER, Characteristics);
            f.rva = sec.VirtualAddress;
            f.technical_explanation = "Section '" + sec_name + "' has both IMAGE_SCN_MEM_EXECUTE and IMAGE_SCN_MEM_WRITE flags enabled. "
                                      "Modern security practices (DEP / W^X) prohibit writable executable sections. "
                                      "This characteristic is commonly produced by packers, self-modifying code, or manual binary patches.";
            f.detection_method = "Section Characteristic Flags Inspection (MEM_EXECUTE | MEM_WRITE)";
            f.supporting_evidence = "Section: " + sec_name + " | Characteristics: 0x" + to_hex_string(sec.Characteristics);
            report.findings.push_back(f);
        }

        // Non-code section marked executable
        if (is_exec && (sec_name == ".data" || sec_name == ".rdata" || sec_name == ".rsrc" || sec_name == ".reloc"))
        {
            ForensicsFinding f;
            f.title = "Standard Data Section Marked Executable (" + sec_name + ")";
            f.category = ForensicsCategory::PeStructuralAnomaly;
            f.severity = ForensicsSeverity::High;
            f.confidence = ForensicsConfidence::High;
            f.rva = sec.VirtualAddress;
            f.technical_explanation = "Standard data section '" + sec_name + "' is configured with execute permissions. "
                                      "Standard compilers do not execute code from data sections. This indicates potential shellcode "
                                      "staging, payload injection, or patch redirect.";
            f.detection_method = "Section Permission Heuristic";
            f.supporting_evidence = "Section: " + sec_name + " | Characteristics: 0x" + to_hex_string(sec.Characteristics);
            report.findings.push_back(f);
        }

        // Non-standard section name indicative of patches/tools
        std::string lower_sec = sec_name;
        for (char &c : lower_sec) c = static_cast<char>(std::tolower(c));
        if (lower_sec == ".patch" || lower_sec == ".hook" || lower_sec == ".caves" || lower_sec == ".scylla" ||
            lower_sec == ".cff" || lower_sec == ".lordpe" || lower_sec == ".newtext")
        {
            ForensicsFinding f;
            f.title = "Known Binary Patch / Rebuilder Section (" + sec_name + ")";
            f.category = ForensicsCategory::BinaryModification;
            f.severity = ForensicsSeverity::High;
            f.confidence = ForensicsConfidence::Confirmed;
            f.rva = sec.VirtualAddress;
            f.file_offset = sec.PointerToRawData;
            f.technical_explanation = "The section name '" + sec_name + "' matches known binary patch injection or dumping tool signatures. "
                                      "Reverse engineers and binary modifying tools commonly append dedicated patch sections.";
            f.detection_method = "Section Name Signature Analysis";
            f.supporting_evidence = "Section: " + sec_name + " | VirtualAddress: 0x" + to_hex_string(sec.VirtualAddress);
            report.findings.push_back(f);
        }

        // Abnormal code caves / slack space between VirtualSize and SizeOfRawData
        if (options.analyze_code_caves && is_exec && sec.SizeOfRawData > sec.Misc.VirtualSize && sec.Misc.VirtualSize > 0)
        {
            size_t slack_size = sec.SizeOfRawData - sec.Misc.VirtualSize;
            if (slack_size >= 16 && sec.PointerToRawData + sec.Misc.VirtualSize + slack_size <= size)
            {
                const uint8_t *slack_ptr = data + sec.PointerToRawData + sec.Misc.VirtualSize;
                bool has_non_zero = false;
                size_t non_zero_count = 0;
                for (size_t s = 0; s < slack_size; ++s)
                {
                    if (slack_ptr[s] != 0x00)
                    {
                        has_non_zero = true;
                        non_zero_count++;
                    }
                }

                if (has_non_zero && non_zero_count >= 8)
                {
                    ForensicsFinding f;
                    f.title = "Non-Zero Slack Space in Executable Section (Code Cave Candidate)";
                    f.category = ForensicsCategory::PeStructuralAnomaly;
                    f.severity = ForensicsSeverity::Medium;
                    f.confidence = ForensicsConfidence::Medium;
                    f.file_offset = sec.PointerToRawData + sec.Misc.VirtualSize;
                    f.rva = sec.VirtualAddress + sec.Misc.VirtualSize;
                    f.length = slack_size;
                    f.current_bytes.assign(slack_ptr, slack_ptr + std::min(slack_size, static_cast<size_t>(32)));
                    f.disassembly = simple_disassemble_x86_x64(slack_ptr, std::min(slack_size, static_cast<size_t>(32)),
                                                               report.image_base + f.rva, is_64bit);
                    f.technical_explanation = "Section '" + sec_name + "' contains " + std::to_string(slack_size) +
                                              " bytes of file padding beyond its declared VirtualSize, containing " +
                                              std::to_string(non_zero_count) + " non-zero bytes. Clean compiler linkers pad "
                                              "slack space with zeroes. Non-zero bytes in executable slack space often indicate "
                                              "inline code cave patches or hook detour stubs.";
                    f.detection_method = "Section Slack Space Analysis";
                    f.supporting_evidence = "Section: " + sec_name + " | Slack: " + std::to_string(slack_size) + " bytes";
                    report.findings.push_back(f);
                }
            }
        }
    }

    // Multiple executable sections
    if (exec_section_count > 1)
    {
        ForensicsFinding f;
        f.title = "Multiple Executable Sections (" + std::to_string(exec_section_count) + " code sections)";
        f.category = ForensicsCategory::PeStructuralAnomaly;
        f.severity = ForensicsSeverity::Medium;
        f.confidence = ForensicsConfidence::Medium;
        f.technical_explanation = "The binary declares " + std::to_string(exec_section_count) + " executable sections. "
                                  "Standard compiler configurations (MSVC, GCC) typically emit a single executable code section (.text). "
                                  "Additional executable sections often represent injected hooks, packers, or manual code extensions.";
        f.detection_method = "Section Characteristics Aggregation (count(MEM_EXECUTE) > 1)";
        f.supporting_evidence = "Executable sections count = " + std::to_string(exec_section_count);
        report.findings.push_back(f);
    }

    // Unusual entry point placement
    if (entry_point != 0)
    {
        if (!ep_found_in_section)
        {
            ForensicsFinding f;
            f.title = "Entry Point Outside Any Section Boundary";
            f.category = ForensicsCategory::BinaryModification;
            f.severity = ForensicsSeverity::Critical;
            f.confidence = ForensicsConfidence::High;
            f.rva = entry_point;
            f.technical_explanation = "AddressOfEntryPoint (0x" + to_hex_string(entry_point) +
                                      ") does not fall within any section mapped by the section headers. "
                                      "This execution redirect indicates severe header tampering or manual entry point hijacking.";
            f.detection_method = "Entry Point Boundary Validation";
            f.supporting_evidence = "AddressOfEntryPoint = 0x" + to_hex_string(entry_point);
            report.findings.push_back(f);
        }
        else if (!ep_in_exec_sec)
        {
            ForensicsFinding f;
            f.title = "Entry Point in Non-Executable Section (" + ep_section_name + ")";
            f.category = ForensicsCategory::BinaryModification;
            f.severity = ForensicsSeverity::Critical;
            f.confidence = ForensicsConfidence::High;
            f.rva = entry_point;
            f.technical_explanation = "AddressOfEntryPoint points to section '" + ep_section_name +
                                      "', which lacks IMAGE_SCN_MEM_EXECUTE permission. On systems with DEP enabled, "
                                      "this binary will crash immediately on launch unless section permissions are tampered with at runtime.";
            f.detection_method = "Entry Point Section Permission Check";
            f.supporting_evidence = "Section: " + ep_section_name + " | RVA: 0x" + to_hex_string(entry_point);
            report.findings.push_back(f);
        }
        else if (ep_in_writable_sec)
        {
            ForensicsFinding f;
            f.title = "Entry Point in Writable Section (" + ep_section_name + ")";
            f.category = ForensicsCategory::BinaryModification;
            f.severity = ForensicsSeverity::High;
            f.confidence = ForensicsConfidence::Medium;
            f.rva = entry_point;
            f.technical_explanation = "AddressOfEntryPoint points to section '" + ep_section_name + "', which is marked Writable. "
                                      "This is characteristic of self-modifying decryptor stubs, unpackers, or binary patches.";
            f.detection_method = "Entry Point Writable Check";
            f.supporting_evidence = "Section: " + ep_section_name + " | RVA: 0x" + to_hex_string(entry_point);
            report.findings.push_back(f);
        }
    }

    // Overlay analysis
    if (options.analyze_overlay && size > max_physical_end)
    {
        uint64_t overlay_sz = size - max_physical_end;
        report.overlay_offset = max_physical_end;
        report.overlay_size = overlay_sz;

        ForensicsFinding f;
        f.title = "Appended Overlay Data (" + std::to_string(overlay_sz) + " bytes)";
        f.category = ForensicsCategory::BinaryModification;
        f.severity = ForensicsSeverity::Medium;
        f.confidence = ForensicsConfidence::Confirmed;
        f.file_offset = max_physical_end;
        f.length = static_cast<size_t>(std::min(overlay_sz, static_cast<uint64_t>(64)));
        f.current_bytes.assign(data + max_physical_end, data + max_physical_end + f.length);

        // Check overlay magic
        std::string overlay_type = "Raw Binary / Data";
        if (overlay_sz >= 2 && data[max_physical_end] == 'M' && data[max_physical_end + 1] == 'Z')
        {
            overlay_type = "Embedded Executable (MZ/PE)";
            f.severity = ForensicsSeverity::High;
        }
        else if (overlay_sz >= 4 && data[max_physical_end] == 'P' && data[max_physical_end + 1] == 'K' &&
                 data[max_physical_end + 2] == 0x03 && data[max_physical_end + 3] == 0x04)
        {
            overlay_type = "ZIP Archive";
        }
        else if (overlay_sz >= 4 && data[max_physical_end] == 'R' && data[max_physical_end + 1] == 'a' &&
                 data[max_physical_end + 2] == 'r' && data[max_physical_end + 3] == '!')
        {
            overlay_type = "RAR Archive";
        }
        else if (overlay_sz >= 6 && data[max_physical_end] == '7' && data[max_physical_end + 1] == 'z' &&
                 data[max_physical_end + 2] == static_cast<uint8_t>('\xBC'))
        {
            overlay_type = "7-Zip Archive";
        }
        else if (overlay_sz >= 4 && std::memcmp(data + max_physical_end, "MDMP", 4) == 0)
        {
            overlay_type = "WinDbg / Microsoft Minidump";
            f.category = ForensicsCategory::DebuggerArtifact;
            f.tool_attribution = "WinDbg";
        }

        f.technical_explanation = "The file contains " + std::to_string(overlay_sz) + " bytes of unmapped overlay data appended "
                                  "past the physical end of all sections (offset 0x" + to_hex_string(max_physical_end) + "). "
                                  "Detected type: " + overlay_type + ". Overlays are used by installers, self-extractors, "
                                  "or malware to store encrypted payloads and configuration blocks.";
        f.detection_method = "Physical File Size vs Section Table Raw Bounds";
        f.supporting_evidence = "Overlay Size: " + std::to_string(overlay_sz) + " bytes | Type: " + overlay_type;
        report.findings.push_back(f);
    }

    // Debug Directory & CodeView (PDB) analysis
    if (debug_dir_rva != 0 && debug_dir_size >= sizeof(IMAGE_DEBUG_DIRECTORY))
    {
        // Translate debug_dir_rva to file offset
        size_t debug_file_offset = 0;
        for (size_t i = 0; i < file_hdr->NumberOfSections; ++i)
        {
            const auto &sec = sections[i];
            if (debug_dir_rva >= sec.VirtualAddress && debug_dir_rva < sec.VirtualAddress + sec.SizeOfRawData)
            {
                debug_file_offset = sec.PointerToRawData + (debug_dir_rva - sec.VirtualAddress);
                break;
            }
        }

        if (debug_file_offset > 0 && debug_file_offset + debug_dir_size <= size)
        {
            size_t entry_count = debug_dir_size / sizeof(IMAGE_DEBUG_DIRECTORY);
            const auto *debug_entries = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(data + debug_file_offset);

            for (size_t d = 0; d < entry_count; ++d)
            {
                const auto &entry = debug_entries[d];
                if (entry.Type == IMAGE_DEBUG_TYPE_CODEVIEW && entry.PointerToRawData > 0 &&
                    entry.PointerToRawData + entry.SizeOfData <= size)
                {
                    const uint8_t *cv_data = data + entry.PointerToRawData;
                    if (entry.SizeOfData >= 24 && std::memcmp(cv_data, "RSDS", 4) == 0)
                    {
                        // RSDS format: 'RSDS' + GUID (16 bytes) + Age (4 bytes) + PDB Path (null-terminated UTF-8)
                        const char *pdb_ptr = reinterpret_cast<const char*>(cv_data + 24);
                        size_t max_pdb_len = entry.SizeOfData - 24;
                        size_t pdb_len = 0;
                        while (pdb_len < max_pdb_len && pdb_ptr[pdb_len] != '\0') pdb_len++;

                        std::string pdb_path(pdb_ptr, pdb_len);
                        report.pdb_path = pdb_path;

                        // Check PDB path for suspicious tools or keywords
                        std::string lower_pdb = pdb_path;
                        for (char &c : lower_pdb) c = static_cast<char>(std::tolower(c));

                        if (lower_pdb.find("patch") != std::string::npos || lower_pdb.find("crack") != std::string::npos ||
                            lower_pdb.find("hook") != std::string::npos || lower_pdb.find("cheat") != std::string::npos ||
                            lower_pdb.find("x64dbg") != std::string::npos || lower_pdb.find("olly") != std::string::npos)
                        {
                            ForensicsFinding f;
                            f.title = "Suspicious Tool / Patch Keyword in PDB Path";
                            f.category = ForensicsCategory::DebuggerArtifact;
                            f.severity = ForensicsSeverity::High;
                            f.confidence = ForensicsConfidence::Confirmed;
                            f.file_offset = entry.PointerToRawData + 24;
                            f.technical_explanation = "The embedded CodeView PDB path references debug, hook, or patch keywords: '" +
                                                      pdb_path + "'. This confirms development or modification associated with patching tools.";
                            f.detection_method = "CodeView Debug Directory PDB Inspection";
                            f.supporting_evidence = "PDB: " + pdb_path;
                            report.findings.push_back(f);
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// 5. Instruction-Aware Patch Pattern Analysis
// ============================================================================

static void analyze_executable_patch_patterns(
    const uint8_t *data,
    size_t size,
    ForensicsReport &report,
    const ForensicsAnalysisOptions &options)
{
    if (!options.analyze_patch_patterns) return;

    auto *dos_hdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    size_t pe_sig_offset = static_cast<size_t>(dos_hdr->e_lfanew);
    auto *file_hdr = reinterpret_cast<const IMAGE_FILE_HEADER*>(data + pe_sig_offset + 4);
    size_t opt_offset = pe_sig_offset + 4 + sizeof(IMAGE_FILE_HEADER);
    uint16_t opt_magic = *reinterpret_cast<const uint16_t*>(data + opt_offset);
    bool is_64bit = (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);

    size_t sec_table_offset = opt_offset + file_hdr->SizeOfOptionalHeader;
    const auto *sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(data + sec_table_offset);

    for (size_t s = 0; s < file_hdr->NumberOfSections; ++s)
    {
        const auto &sec = sections[s];
        if (!(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        if (sec.PointerToRawData == 0 || sec.SizeOfRawData == 0) continue;
        if (sec.PointerToRawData + sec.SizeOfRawData > size) continue;

        const uint8_t *sec_data = data + sec.PointerToRawData;
        size_t sec_len = std::min(static_cast<size_t>(sec.SizeOfRawData),
                                  sec.Misc.VirtualSize > 0 ? static_cast<size_t>(sec.Misc.VirtualSize) : static_cast<size_t>(sec.SizeOfRawData));

        size_t i = 0;
        while (i < sec_len && report.findings.size() < options.max_findings)
        {
            uint64_t cur_file_offset = sec.PointerToRawData + i;
            uint32_t cur_rva = sec.VirtualAddress + static_cast<uint32_t>(i);
            uintptr_t cur_va = report.image_base + cur_rva;

            // 1. Detect NOP sequences (>= 5 consecutive NOPs)
            if (sec_data[i] == 0x90)
            {
                size_t n_nops = 0;
                while (i + n_nops < sec_len && sec_data[i + n_nops] == 0x90)
                {
                    n_nops++;
                }

                // If >= 5 NOPs, check whether this is simple function alignment padding
                if (n_nops >= 5)
                {
                    // Check if previous byte was a returning instruction (RET = C3 / C2, or JMP = E9/EB)
                    bool after_ret = (i > 0 && (sec_data[i - 1] == 0xC3 || sec_data[i - 1] == 0xC2 || sec_data[i - 1] == 0xCC));
                    // Function alignment padding typically ends at a 16-byte boundary
                    bool ends_on_align16 = ((cur_rva + n_nops) % 16 == 0);

                    // If not standard alignment padding, flag as potential NOP sled or patched-out instruction sequence
                    if (!(after_ret && ends_on_align16) || n_nops >= 16)
                    {
                        ForensicsFinding f;
                        f.title = "Suspicious NOP Sequence (" + std::to_string(n_nops) + " bytes)";
                        f.category = ForensicsCategory::PatchPattern;
                        f.severity = (n_nops >= 16) ? ForensicsSeverity::High : ForensicsSeverity::Medium;
                        f.confidence = (after_ret && ends_on_align16) ? ForensicsConfidence::Low : ForensicsConfidence::High;
                        f.file_offset = cur_file_offset;
                        f.rva = cur_rva;
                        f.virtual_address = cur_va;
                        f.length = n_nops;
                        f.current_bytes.assign(sec_data + i, sec_data + i + std::min(n_nops, static_cast<size_t>(32)));
                        f.disassembly = simple_disassemble_x86_x64(sec_data + i, std::min(n_nops, static_cast<size_t>(32)), cur_va, is_64bit);
                        f.technical_explanation = "Detected a contiguous block of " + std::to_string(n_nops) + " NOP (0x90) instructions. "
                                                  "When instructions are patched out to bypass conditional security checks, license validations, "
                                                  "or logging routines, patchers frequently overwrite original code with NOP sleds.";
                        f.detection_method = "Instruction-Aware Pattern Scanner (NOP sequence >= 5)";
                        f.supporting_evidence = "NOP length = " + std::to_string(n_nops) + " bytes at RVA 0x" + to_hex_string(cur_rva);
                        report.findings.push_back(f);
                        report.count_patch_patterns++;
                    }
                }
                i += n_nops;
                continue;
            }

            // 2. Detect INT3 sequences (>= 4 consecutive INT3s not on alignment boundary)
            if (sec_data[i] == 0xCC)
            {
                size_t n_int3 = 0;
                while (i + n_int3 < sec_len && sec_data[i + n_int3] == 0xCC)
                {
                    n_int3++;
                }

                if (n_int3 >= 4)
                {
                    bool after_ret = (i > 0 && (sec_data[i - 1] == 0xC3 || sec_data[i - 1] == 0xC2));
                    bool ends_on_align16 = ((cur_rva + n_int3) % 16 == 0);

                    if (!(after_ret && ends_on_align16) || n_int3 >= 16)
                    {
                        ForensicsFinding f;
                        f.title = "INT3 Software Breakpoint Sequence (" + std::to_string(n_int3) + " bytes)";
                        f.category = ForensicsCategory::PatchPattern;
                        f.severity = ForensicsSeverity::Medium;
                        f.confidence = (after_ret && ends_on_align16) ? ForensicsConfidence::Low : ForensicsConfidence::High;
                        f.file_offset = cur_file_offset;
                        f.rva = cur_rva;
                        f.virtual_address = cur_va;
                        f.length = n_int3;
                        f.current_bytes.assign(sec_data + i, sec_data + i + std::min(n_int3, static_cast<size_t>(32)));
                        f.disassembly = simple_disassemble_x86_x64(sec_data + i, std::min(n_int3, static_cast<size_t>(32)), cur_va, is_64bit);
                        f.technical_explanation = "A run of " + std::to_string(n_int3) + " INT3 (0xCC) breakpoint instructions was identified. "
                                                  "While debug builds use 0xCC for padding, in release binaries INT3 clusters often represent "
                                                  "active debugger breakpoint tables or patched-out dead code blocks.";
                        f.detection_method = "Instruction-Aware Pattern Scanner (INT3 cluster >= 4)";
                        f.supporting_evidence = "INT3 count = " + std::to_string(n_int3) + " at RVA 0x" + to_hex_string(cur_rva);
                        report.findings.push_back(f);
                        report.count_patch_patterns++;
                    }
                }
                i += n_int3;
                continue;
            }

            // 3. Detect Short Jump No-Op (EB 00)
            if (sec_data[i] == 0xEB && i + 1 < sec_len && sec_data[i + 1] == 0x00)
            {
                ForensicsFinding f;
                f.title = "Zero-Length Short Jump (EB 00 Patch Footprint)";
                f.category = ForensicsCategory::PatchPattern;
                f.severity = ForensicsSeverity::High;
                f.confidence = ForensicsConfidence::High;
                f.file_offset = cur_file_offset;
                f.rva = cur_rva;
                f.virtual_address = cur_va;
                f.length = 2;
                f.current_bytes = {0xEB, 0x00};
                f.disassembly = "0x" + to_hex_string(cur_va) + ": EB 00              JMP SHORT +0\n";
                f.technical_explanation = "Found an unconditional short jump with relative offset 0 ('JMP $+2'). "
                                          "Standard compilers never emit zero-displacement jumps. This is a classic signature "
                                          "of manual hex editing where a 2-byte conditional jump (e.g. 74 xx JZ) was replaced "
                                          "with EB 00 to neutralize the branch without altering instruction lengths.";
                f.detection_method = "Zero-Displacement Jump Heuristic (EB 00)";
                f.supporting_evidence = "Opcode: EB 00 at RVA 0x" + to_hex_string(cur_rva);
                report.findings.push_back(f);
                report.count_patch_patterns++;
                i += 2;
                continue;
            }

            // 4. Detect Forced Function Return Bypass: 31 C0 C3 (xor eax, eax; ret) or B8 01 00 00 00 C3 (mov eax, 1; ret)
            if (i + 2 < sec_len && (sec_data[i] == 0x31 || sec_data[i] == 0x33) && sec_data[i + 1] == 0xC0 && sec_data[i + 2] == 0xC3)
            {
                // Check if this occurs at the start of a function (immediately preceded by RET or INT3 or section start)
                bool at_func_start = (i == 0 || sec_data[i - 1] == 0xC3 || sec_data[i - 1] == 0xCC || sec_data[i - 1] == 0x90);
                if (at_func_start)
                {
                    ForensicsFinding f;
                    f.title = "Forced Return Override (XOR EAX, EAX; RET)";
                    f.category = ForensicsCategory::PatchPattern;
                    f.severity = ForensicsSeverity::Medium;
                    f.confidence = ForensicsConfidence::Medium;
                    f.file_offset = cur_file_offset;
                    f.rva = cur_rva;
                    f.virtual_address = cur_va;
                    f.length = 3;
                    f.current_bytes = {sec_data[i], sec_data[i + 1], sec_data[i + 2]};
                    f.disassembly = simple_disassemble_x86_x64(sec_data + i, 3, cur_va, is_64bit);
                    f.technical_explanation = "Immediate return sequence 'XOR EAX, EAX; RET' detected at function start. "
                                              "This pattern forces functions to immediately return 0 (STATUS_SUCCESS / FALSE), "
                                              "commonly used in binary patching to disable telemetry, error checking, or security validations.";
                    f.detection_method = "Immediate Return Stub Detection";
                    f.supporting_evidence = "Opcodes: 31 C0 C3 at RVA 0x" + to_hex_string(cur_rva);
                    report.findings.push_back(f);
                    report.count_patch_patterns++;
                }
                i += 3;
                continue;
            }

            if (i + 5 < sec_len && sec_data[i] == 0xB8 && sec_data[i + 1] == 0x01 && sec_data[i + 2] == 0x00 &&
                sec_data[i + 3] == 0x00 && sec_data[i + 4] == 0x00 && sec_data[i + 5] == 0xC3)
            {
                bool at_func_start = (i == 0 || sec_data[i - 1] == 0xC3 || sec_data[i - 1] == 0xCC || sec_data[i - 1] == 0x90);
                if (at_func_start)
                {
                    ForensicsFinding f;
                    f.title = "Forced Success Return Override (MOV EAX, 1; RET)";
                    f.category = ForensicsCategory::PatchPattern;
                    f.severity = ForensicsSeverity::High;
                    f.confidence = ForensicsConfidence::High;
                    f.file_offset = cur_file_offset;
                    f.rva = cur_rva;
                    f.virtual_address = cur_va;
                    f.length = 6;
                    f.current_bytes.assign(sec_data + i, sec_data + i + 6);
                    f.disassembly = simple_disassemble_x86_x64(sec_data + i, 6, cur_va, is_64bit);
                    f.technical_explanation = "Immediate success return sequence 'MOV EAX, 1; RET' identified at function start. "
                                              "This is one of the most prominent patching signatures in reverse engineering, "
                                              "frequently applied to force authentication, registration, or integrity checks to evaluate true.";
                    f.detection_method = "Forced Success Return Stub Detection";
                    f.supporting_evidence = "Opcodes: B8 01 00 00 00 C3 at RVA 0x" + to_hex_string(cur_rva);
                    report.findings.push_back(f);
                    report.count_patch_patterns++;
                }
                i += 6;
                continue;
            }

            i++;
        }
    }
}

// ============================================================================
// 6. Debugger and Reverse-Engineering Tool Fingerprinting
// ============================================================================

static void analyze_tool_and_debugger_signatures(
    const uint8_t *data,
    size_t size,
    ForensicsReport &report,
    const ForensicsAnalysisOptions &options)
{
    if (!options.analyze_debugger_artifacts) return;

    // Search for signatures in the file
    // 1. x64dbg / x32dbg string markers (.dd64, .dd32, 1337 patch)
    std::string text_repr;
    text_repr.reserve(std::min(size, static_cast<size_t>(2 * 1024 * 1024)));
    for (size_t i = 0; i < std::min(size, static_cast<size_t>(2 * 1024 * 1024)); ++i)
    {
        char c = static_cast<char>(data[i]);
        text_repr += (std::isprint(static_cast<unsigned char>(c)) || c == '\n' || c == '\r') ? c : '.';
    }

    // x64dbg .dd64
    size_t pos_dd64 = text_repr.find(".dd64");
    if (pos_dd64 != std::string::npos)
    {
        ForensicsFinding f;
        f.title = "x64dbg Database Artifact (.dd64 reference)";
        f.category = ForensicsCategory::DebuggerArtifact;
        f.severity = ForensicsSeverity::High;
        f.confidence = ForensicsConfidence::Confirmed;
        f.tool_attribution = "x64dbg";
        f.file_offset = pos_dd64;
        f.length = 5;
        f.current_bytes = {'.', 'd', 'd', '6', '4'};
        f.technical_explanation = "Found reference to an x64dbg database (.dd64). x64dbg stores user bookmarks, "
                                  "labels, breakpoints, and patch history in .dd64 database files.";
        f.detection_method = "Debugger Signature Database (SIG_X64DBG_DB_REF)";
        f.supporting_evidence = "Matched string '.dd64' at file offset 0x" + to_hex_string(pos_dd64);
        report.findings.push_back(f);
        report.count_debugger_artifacts++;
    }

    size_t pos_dd32 = text_repr.find(".dd32");
    if (pos_dd32 != std::string::npos)
    {
        ForensicsFinding f;
        f.title = "x32dbg Database Artifact (.dd32 reference)";
        f.category = ForensicsCategory::DebuggerArtifact;
        f.severity = ForensicsSeverity::High;
        f.confidence = ForensicsConfidence::Confirmed;
        f.tool_attribution = "x64dbg / x32dbg";
        f.file_offset = pos_dd32;
        f.length = 5;
        f.current_bytes = {'.', 'd', 'd', '3', '2'};
        f.technical_explanation = "Found reference to an x32dbg database (.dd32). Indicates debugging or patching in 32-bit x64dbg.";
        f.detection_method = "Debugger Signature Database (SIG_X64DBG_DB_REF)";
        f.supporting_evidence = "Matched string '.dd32' at file offset 0x" + to_hex_string(pos_dd32);
        report.findings.push_back(f);
        report.count_debugger_artifacts++;
    }

    // ScyllaHide
    size_t pos_scylla_hide = text_repr.find("ScyllaHide");
    if (pos_scylla_hide != std::string::npos)
    {
        ForensicsFinding f;
        f.title = "ScyllaHide Anti-Anti-Debug Artifact";
        f.category = ForensicsCategory::DebuggerArtifact;
        f.severity = ForensicsSeverity::High;
        f.confidence = ForensicsConfidence::Confirmed;
        f.tool_attribution = "ScyllaHide";
        f.file_offset = pos_scylla_hide;
        f.length = 10;
        f.current_bytes.assign(data + pos_scylla_hide, data + pos_scylla_hide + 10);
        f.technical_explanation = "Identified ScyllaHide signature string. ScyllaHide is an advanced anti-anti-debugging plugin "
                                  "used with x64dbg and IDA Pro to evade malware debugger detection checks.";
        f.detection_method = "Debugger Signature Database (SIG_SCYLLAHIDE_HOOK)";
        f.supporting_evidence = "Matched string 'ScyllaHide' at file offset 0x" + to_hex_string(pos_scylla_hide);
        report.findings.push_back(f);
        report.count_debugger_artifacts++;
    }

    // TitanEngine
    size_t pos_titan = text_repr.find("TitanEngine");
    if (pos_titan != std::string::npos)
    {
        ForensicsFinding f;
        f.title = "TitanEngine Debugger Engine Artifact";
        f.category = ForensicsCategory::DebuggerArtifact;
        f.severity = ForensicsSeverity::High;
        f.confidence = ForensicsConfidence::High;
        f.tool_attribution = "TitanEngine";
        f.file_offset = pos_titan;
        f.length = 11;
        f.current_bytes.assign(data + pos_titan, data + pos_titan + 11);
        f.technical_explanation = "TitanEngine library reference identified. TitanEngine is a specialized unpacking and "
                                  "debugger hooking engine used in automated unpackers and early x64dbg components.";
        f.detection_method = "Debugger Signature Database (SIG_TITANENGINE_REF)";
        f.supporting_evidence = "Matched string 'TitanEngine' at file offset 0x" + to_hex_string(pos_titan);
        report.findings.push_back(f);
        report.count_debugger_artifacts++;
    }

    // OllyDbg .udd
    size_t pos_udd = text_repr.find(".udd");
    if (pos_udd != std::string::npos)
    {
        ForensicsFinding f;
        f.title = "OllyDbg Session Database (.udd reference)";
        f.category = ForensicsCategory::DebuggerArtifact;
        f.severity = ForensicsSeverity::High;
        f.confidence = ForensicsConfidence::Confirmed;
        f.tool_attribution = "OllyDbg";
        f.file_offset = pos_udd;
        f.length = 4;
        f.current_bytes = {'.', 'u', 'd', 'd'};
        f.technical_explanation = "Found reference to an OllyDbg session file (.udd). OllyDbg stores user patch notes and breakpoints in .udd files.";
        f.detection_method = "Debugger Signature Database (SIG_OLLYDBG_UDD_REF)";
        f.supporting_evidence = "Matched string '.udd' at file offset 0x" + to_hex_string(pos_udd);
        report.findings.push_back(f);
        report.count_debugger_artifacts++;
    }

    // IDA Pro .idb / .i64
    size_t pos_idb = text_repr.find(".idb");
    if (pos_idb == std::string::npos) pos_idb = text_repr.find(".i64");
    if (pos_idb != std::string::npos)
    {
        ForensicsFinding f;
        f.title = "IDA Pro Database Reference (.idb/.i64)";
        f.category = ForensicsCategory::DebuggerArtifact;
        f.severity = ForensicsSeverity::Medium;
        f.confidence = ForensicsConfidence::High;
        f.tool_attribution = "IDA Pro";
        f.file_offset = pos_idb;
        f.length = 4;
        f.current_bytes.assign(data + pos_idb, data + pos_idb + 4);
        f.technical_explanation = "Identified reference to an IDA Pro database (.idb or .i64). Indicates reverse engineering artifacts in binary metadata.";
        f.detection_method = "Debugger Signature Database (SIG_IDA_DB_REF)";
        f.supporting_evidence = "Matched string at file offset 0x" + to_hex_string(pos_idb);
        report.findings.push_back(f);
        report.count_debugger_artifacts++;
    }

    // Ghidra .gpr / .rep
    size_t pos_gpr = text_repr.find(".gpr");
    if (pos_gpr != std::string::npos)
    {
        ForensicsFinding f;
        f.title = "Ghidra Project Artifact (.gpr reference)";
        f.category = ForensicsCategory::DebuggerArtifact;
        f.severity = ForensicsSeverity::Medium;
        f.confidence = ForensicsConfidence::High;
        f.tool_attribution = "Ghidra";
        f.file_offset = pos_gpr;
        f.length = 4;
        f.current_bytes = {'.', 'g', 'p', 'r'};
        f.technical_explanation = "Identified Ghidra project file extension (.gpr). Indicates the executable path or metadata originated from a Ghidra project export.";
        f.detection_method = "Debugger Signature Database (SIG_GHIDRA_PROJECT_REF)";
        f.supporting_evidence = "Matched string '.gpr' at file offset 0x" + to_hex_string(pos_gpr);
        report.findings.push_back(f);
        report.count_debugger_artifacts++;
    }
}

// ============================================================================
// 7. Memory vs. Disk Comparison Integration
// ============================================================================

static void analyze_memory_vs_disk_forensics(
    DWORD pid,
    const std::string &disk_file_path,
    uintptr_t live_base,
    ForensicsReport &report,
    const ForensicsAnalysisOptions &options,
    std::function<void(float, const std::string&)> progress_cb,
    std::atomic<bool> *abort_flag)
{
    if (!options.analyze_memory_vs_disk || pid == 0) return;

    if (progress_cb) progress_cb(0.3f, "Performing memory vs. disk integrity comparison...");

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc || hProc == INVALID_HANDLE_VALUE)
    {
        report.summary_notes.push_back("Failed to open process handle for PID " + std::to_string(pid) + " (Error: " + std::to_string(GetLastError()) + ")");
        return;
    }

    PeIntegrityOptions int_opt;
    int_opt.include_expected_differences = false; // Only anomalous differences
    int_opt.perform_hook_analysis = true;

    PeIntegrityReport int_report;
    std::string err;
    bool ok = compare_pe_integrity(hProc, live_base, disk_file_path, int_opt, int_report, err, abort_flag, progress_cb, nullptr);
    CloseHandle(hProc);

    if (!ok)
    {
        report.summary_notes.push_back("Memory vs disk comparison warning: " + err);
        return;
    }

    // Convert PE integrity differences into Forensics findings
    for (const auto &d : int_report.differences)
    {
        if (d.is_expected) continue;

        ForensicsFinding f;
        f.rva = d.rva;
        f.virtual_address = d.virtual_address;
        f.file_offset = d.file_offset;
        f.length = d.length;
        f.has_baseline = true;
        f.original_bytes = d.disk_bytes;
        f.current_bytes = d.live_bytes;

        // Disassemble modified bytes
        bool is_64 = (int_report.metadata.architecture == "x64");
        f.disassembly = "Original Disk Disassembly:\n" +
                        simple_disassemble_x86_x64(d.disk_bytes.data(), d.disk_bytes.size(), d.virtual_address, is_64) +
                        "\nLive Memory Disassembly:\n" +
                        simple_disassemble_x86_x64(d.live_bytes.data(), d.live_bytes.size(), d.virtual_address, is_64);

        if (d.is_hook_candidate)
        {
            f.category = ForensicsCategory::InlineHook;
            f.severity = ForensicsSeverity::Critical;
            f.confidence = ForensicsConfidence::Confirmed;
            f.title = "Inline Hook Detour in " + d.section_name;
            f.technical_explanation = "Instruction redirection (hook) detected in " + d.section_name + " at 0x" +
                                      to_hex_string(d.virtual_address) + ". Detour targets 0x" +
                                      to_hex_string(d.hook_target_address) + " (" + d.hook_target_module +
                                      " in " + d.hook_target_mem_type + "). " + d.explanation;
            f.detection_method = "Memory vs Disk Instruction Control Flow Analysis";
            f.supporting_evidence = "Target: 0x" + to_hex_string(d.hook_target_address) +
                                    " (" + d.hook_target_module + ") | Type: " + d.hook_target_mem_type;
            report.count_memory_mods++;
        }
        else if (d.category == PeIntegrityCategory::ModifiedExecutableCode)
        {
            f.category = ForensicsCategory::MemoryModification;
            f.severity = ForensicsSeverity::Critical;
            f.confidence = ForensicsConfidence::Confirmed;
            f.title = "Modified Executable Code in " + d.section_name;
            f.technical_explanation = "Executable instructions in section " + d.section_name + " differ from on-disk image bytes. "
                                      "Live memory was modified after Windows loader initialization: " + d.explanation;
            f.detection_method = "Memory vs Disk Executable Page Comparison";
            f.supporting_evidence = "Changed bytes: " + std::to_string(d.length) + " at VA 0x" + to_hex_string(d.virtual_address);
            report.count_memory_mods++;
        }
        else if (d.category == PeIntegrityCategory::ImportAddressTable)
        {
            f.category = ForensicsCategory::MemoryModification;
            f.severity = (d.severity == PeIntegritySeverity::Critical) ? ForensicsSeverity::Critical : ForensicsSeverity::Medium;
            f.confidence = ForensicsConfidence::Confirmed;
            f.title = "IAT Hook / Redirection in " + d.section_name;
            f.technical_explanation = d.explanation;
            f.detection_method = "Import Address Table Integrity Analysis";
            f.supporting_evidence = "RVA 0x" + to_hex_string(d.rva);
            report.count_memory_mods++;
        }
        else
        {
            f.category = ForensicsCategory::MemoryModification;
            f.severity = ForensicsSeverity::Medium;
            f.confidence = ForensicsConfidence::High;
            f.title = "Modified Memory in " + d.section_name;
            f.technical_explanation = d.explanation;
            f.detection_method = "Memory vs Disk Comparison";
            f.supporting_evidence = "Length: " + std::to_string(d.length) + " bytes";
            report.count_memory_mods++;
        }

        report.findings.push_back(f);
    }
}

// ============================================================================
// 8. Public High-Level Analysis Entry Points
// ============================================================================

bool analyze_binary_forensics_file(
    const std::string &disk_file_path,
    const std::vector<uint8_t> &file_bytes,
    ForensicsReport &out_report,
    const ForensicsAnalysisOptions &options,
    std::function<void(float, const std::string&)> progress_cb,
    std::atomic<bool> *abort_flag)
{
    out_report = ForensicsReport();
    out_report.file_path = disk_file_path;
    out_report.file_size = file_bytes.size();
    out_report.analysis_timestamp = static_cast<uint64_t>(std::time(nullptr));

    size_t last_sep = disk_file_path.find_last_of("\\/");
    out_report.target_name = (last_sep != std::string::npos) ? disk_file_path.substr(last_sep + 1) : disk_file_path;

    if (file_bytes.empty())
    {
        out_report.error_message = "File data is empty";
        out_report.is_incomplete = true;
        return false;
    }

    if (progress_cb) progress_cb(0.1f, "Analyzing PE headers and structural integrity...");
    if (abort_flag && abort_flag->load()) return false;

    // 1. PE headers and structural anomalies
    analyze_pe_headers_and_structure(file_bytes.data(), file_bytes.size(), out_report, options);
    if (out_report.is_incomplete && !out_report.error_message.empty())
    {
        return false;
    }

    if (progress_cb) progress_cb(0.4f, "Scanning for patch patterns (NOPs, INT3, branch overrides)...");
    if (abort_flag && abort_flag->load()) return false;

    // 2. Patch patterns
    analyze_executable_patch_patterns(file_bytes.data(), file_bytes.size(), out_report, options);

    if (progress_cb) progress_cb(0.7f, "Evaluating debugger and tool fingerprint database...");
    if (abort_flag && abort_flag->load()) return false;

    // 3. Debugger and tool artifacts
    analyze_tool_and_debugger_signatures(file_bytes.data(), file_bytes.size(), out_report, options);

    // Aggregate statistics
    for (const auto &f : out_report.findings)
    {
        if (f.severity == ForensicsSeverity::Critical) out_report.count_critical++;
        else if (f.severity == ForensicsSeverity::High) out_report.count_high++;
        else if (f.severity == ForensicsSeverity::Medium) out_report.count_medium++;
        else if (f.severity == ForensicsSeverity::Low) out_report.count_low++;
        else out_report.count_info++;

        if (f.confidence == ForensicsConfidence::Confirmed) out_report.count_confirmed++;
        if (f.category == ForensicsCategory::BinaryModification) out_report.count_binary_mods++;
    }

    if (progress_cb) progress_cb(1.0f, "Forensics analysis complete.");
    return true;
}

bool analyze_binary_forensics_process(
    DWORD pid,
    const std::string &disk_file_path,
    uintptr_t live_base_address,
    ForensicsReport &out_report,
    const ForensicsAnalysisOptions &options,
    std::function<void(float, const std::string&)> progress_cb,
    std::atomic<bool> *abort_flag)
{
    out_report = ForensicsReport();
    out_report.pid = pid;
    out_report.file_path = disk_file_path;
    out_report.is_live_process = true;
    out_report.analysis_timestamp = static_cast<uint64_t>(std::time(nullptr));

    std::vector<uint8_t> disk_bytes;
    if (!read_binary_file(disk_file_path, disk_bytes))
    {
        out_report.error_message = "Failed to read on-disk image file: " + disk_file_path;
        out_report.is_incomplete = true;
        return false;
    }

    // First perform static file analysis
    if (!analyze_binary_forensics_file(disk_file_path, disk_bytes, out_report, options, progress_cb, abort_flag))
    {
        return false;
    }

    // Next perform memory vs disk comparison
    analyze_memory_vs_disk_forensics(pid, disk_file_path, live_base_address, out_report, options, progress_cb, abort_flag);

    // Recalculate statistics
    out_report.count_critical = 0;
    out_report.count_high = 0;
    out_report.count_medium = 0;
    out_report.count_low = 0;
    out_report.count_info = 0;
    out_report.count_confirmed = 0;

    for (const auto &f : out_report.findings)
    {
        if (f.severity == ForensicsSeverity::Critical) out_report.count_critical++;
        else if (f.severity == ForensicsSeverity::High) out_report.count_high++;
        else if (f.severity == ForensicsSeverity::Medium) out_report.count_medium++;
        else if (f.severity == ForensicsSeverity::Low) out_report.count_low++;
        else out_report.count_info++;

        if (f.confidence == ForensicsConfidence::Confirmed) out_report.count_confirmed++;
    }

    return true;
}

// ============================================================================
// 9. JSON Export & Timeline Integration
// ============================================================================

std::string export_forensics_json(const ForensicsReport &report, bool pretty)
{
    std::ostringstream ss;
    std::string nl = pretty ? "\n" : "";
    std::string ind1 = pretty ? "  " : "";
    std::string ind2 = pretty ? "    " : "";
    std::string ind3 = pretty ? "      " : "";

    auto escape_json = [](const std::string &s) {
        std::string out;
        for (char c : s)
        {
            if (c == '"') out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else if (c == '\t') out += "\\t";
            else out += c;
        }
        return out;
    };

    ss << "{" << nl;
    ss << ind1 << "\"target_name\": \"" << escape_json(report.target_name) << "\"," << nl;
    ss << ind1 << "\"file_path\": \"" << escape_json(report.file_path) << "\"," << nl;
    ss << ind1 << "\"pid\": " << report.pid << "," << nl;
    ss << ind1 << "\"is_live_process\": " << (report.is_live_process ? "true" : "false") << "," << nl;
    ss << ind1 << "\"architecture\": \"" << report.architecture << "\"," << nl;
    ss << ind1 << "\"image_base\": \"0x" << to_hex_string(report.image_base) << "\"," << nl;
    ss << ind1 << "\"entry_point_rva\": \"0x" << to_hex_string(report.entry_point_rva) << "\"," << nl;
    ss << ind1 << "\"timestamp\": " << report.timestamp << "," << nl;
    ss << ind1 << "\"timestamp_str\": \"" << escape_json(report.timestamp_str) << "\"," << nl;
    ss << ind1 << "\"pe_checksum\": \"0x" << to_hex_string(report.pe_checksum) << "\"," << nl;
    ss << ind1 << "\"calculated_checksum\": \"0x" << to_hex_string(report.calculated_checksum) << "\"," << nl;
    ss << ind1 << "\"checksum_matched\": " << (report.checksum_matched ? "true" : "false") << "," << nl;
    ss << ind1 << "\"file_size\": " << report.file_size << "," << nl;
    ss << ind1 << "\"overlay_size\": " << report.overlay_size << "," << nl;
    ss << ind1 << "\"pdb_path\": \"" << escape_json(report.pdb_path) << "\"," << nl;

    ss << ind1 << "\"summary\": {" << nl;
    ss << ind2 << "\"total_findings\": " << report.findings.size() << "," << nl;
    ss << ind2 << "\"critical\": " << report.count_critical << "," << nl;
    ss << ind2 << "\"high\": " << report.count_high << "," << nl;
    ss << ind2 << "\"medium\": " << report.count_medium << "," << nl;
    ss << ind2 << "\"low\": " << report.count_low << "," << nl;
    ss << ind2 << "\"confirmed\": " << report.count_confirmed << "," << nl;
    ss << ind2 << "\"patch_patterns\": " << report.count_patch_patterns << "," << nl;
    ss << ind2 << "\"debugger_artifacts\": " << report.count_debugger_artifacts << nl;
    ss << ind1 << "}," << nl;

    ss << ind1 << "\"findings\": [" << nl;
    for (size_t i = 0; i < report.findings.size(); ++i)
    {
        const auto &f = report.findings[i];
        ss << ind2 << "{" << nl;
        ss << ind3 << "\"title\": \"" << escape_json(f.title) << "\"," << nl;
        ss << ind3 << "\"category\": \"" << forensics_category_to_string(f.category) << "\"," << nl;
        ss << ind3 << "\"severity\": \"" << forensics_severity_to_string(f.severity) << "\"," << nl;
        ss << ind3 << "\"confidence\": \"" << forensics_confidence_to_string(f.confidence) << "\"," << nl;
        ss << ind3 << "\"file_offset\": \"0x" << to_hex_string(f.file_offset) << "\"," << nl;
        ss << ind3 << "\"rva\": \"0x" << to_hex_string(f.rva) << "\"," << nl;
        ss << ind3 << "\"virtual_address\": \"0x" << to_hex_string(f.virtual_address) << "\"," << nl;
        ss << ind3 << "\"length\": " << f.length << "," << nl;
        ss << ind3 << "\"tool_attribution\": \"" << escape_json(f.tool_attribution) << "\"," << nl;
        ss << ind3 << "\"technical_explanation\": \"" << escape_json(f.technical_explanation) << "\"," << nl;
        ss << ind3 << "\"detection_method\": \"" << escape_json(f.detection_method) << "\"," << nl;
        ss << ind3 << "\"supporting_evidence\": \"" << escape_json(f.supporting_evidence) << "\"," << nl;

        std::string hex_cur;
        for (uint8_t b : f.current_bytes) hex_cur += to_hex_string(b);
        ss << ind3 << "\"current_bytes\": \"" << hex_cur << "\"," << nl;

        std::string hex_orig;
        for (uint8_t b : f.original_bytes) hex_orig += to_hex_string(b);
        ss << ind3 << "\"original_bytes\": \"" << hex_orig << "\"" << nl;

        ss << ind2 << "}" << (i + 1 < report.findings.size() ? "," : "") << nl;
    }
    ss << ind1 << "]" << nl;
    ss << "}";

    return ss.str();
}

bool record_forensics_to_timeline(TimelineManager &tm, const ForensicsReport &report)
{
    size_t count = 0;
    for (const auto &f : report.findings)
    {
        if (f.severity == ForensicsSeverity::Critical || f.severity == ForensicsSeverity::High)
        {
            uintptr_t addr = (f.virtual_address != 0) ? f.virtual_address : (report.image_base + f.rva);
            SIZE_T len = f.length > 0 ? f.length : 1;
            std::string note = "Forensics: " + f.title + " - " + f.technical_explanation;
            tm.record_content_changed(
                report.pid,
                addr,
                len,
                PAGE_EXECUTE_READ,
                MEM_IMAGE,
                len,
                note
            );
            count++;
        }
    }
    return count > 0;
}

} // namespace core
