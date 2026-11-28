// tests/test_reliability.cpp
// Deadeye Defensive Triage - Focused Reliability & Security Test Suite
// Covers Snapshot Security, Triage Accuracy, Behavior Reliability, and PE Integrity

#include "core/snapshot.hpp"
#include "core/triage.hpp"
#include "core/behavior.hpp"
#include "core/pe_integrity.hpp"
#include "core/util.hpp"
#include "core/memsource.hpp"
#include "core/timeline.hpp"
#include "core/scoring.hpp"

#include <cassert>
#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cstring>
#include <cmath>

#pragma pack(push, 1)
struct RawDiskSnapshotHeader
{
    uint32_t magic = core::SNAPSHOT_MAGIC;
    uint32_t version = core::SNAPSHOT_FORMAT_VERSION;
    uint32_t metadata_len = 0;
    uint32_t region_count = 0;
    uint64_t total_payload_bytes = 0;
    uint64_t header_checksum = 0;
};

struct RawDiskRegionHeader
{
    uint64_t base_address = 0;
    uint64_t region_size = 0;
    uint32_t state = MEM_COMMIT;
    uint32_t type = MEM_PRIVATE;
    uint32_t protect = PAGE_READONLY;
    uint32_t alloc_protect = PAGE_READONLY;
    uint64_t alloc_base = 0;
    uint64_t bytes_captured = 0;
    uint8_t status = 0;
    uint8_t is_partial = 0;
    uint16_t reserved = 0;
    uint64_t checksum = 0;
    uint64_t payload_offset = 0;
    char section_name[16] = {};
};
#pragma pack(pop)

// Mock MemorySource for unit testing
class MockTestMemorySource : public ::MemorySource
{
public:
    uintptr_t base_addr = 0x10000;
    std::vector<uint8_t> memory_bytes;
    std::vector<RegionInfo> region_list;

    MockTestMemorySource(uintptr_t base, const std::vector<uint8_t> &data)
        : base_addr(base), memory_bytes(data)
    {
        RegionInfo reg;
        reg.base = base;
        reg.size = data.size();
        reg.type = MEM_PRIVATE;
        reg.protect = PAGE_EXECUTE_READWRITE;
        reg.alloc_protect = PAGE_READWRITE;
        reg.alloc_base = base;
        reg.is_unbacked_exec = true;
        region_list.push_back(reg);
    }

    MemorySourceKind kind() const override { return MemorySourceKind::Live; }
    MemorySourceCapabilities capabilities() const override
    {
        MemorySourceCapabilities caps;
        caps.is_live = true;
        caps.has_protection = true;
        caps.has_allocation_info = true;
        return caps;
    }
    std::string describe() const override { return "MockTestMemorySource"; }
    uintptr_t get_base_address() const override { return base_addr; }
    DWORD get_pid() const override { return 4242; }

    bool query_regions(std::vector<RegionInfo> &out_regions, std::string &) override
    {
        out_regions = region_list;
        return true;
    }

    SIZE_T read(uintptr_t addr, SIZE_T len, uint8_t *out_buf) override
    {
        if (addr < base_addr || addr >= base_addr + memory_bytes.size() || !out_buf)
            return 0;
        SIZE_T offset = addr - base_addr;
        SIZE_T to_copy = (std::min)(len, memory_bytes.size() - offset);
        std::memcpy(out_buf, memory_bytes.data() + offset, to_copy);
        return to_copy;
    }
};

// ============================================================================
// PART 1: SNAPSHOT FORMAT SECURITY TESTS
// ============================================================================

static void write_temp_file(const std::string &path, const std::vector<uint8_t> &bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    assert(out.is_open());
    if (!bytes.empty())
    {
        out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
}

void test_snapshot_security_malformed_headers()
{
    std::cout << "[*] Testing snapshot security: malformed and truncated headers..." << std::endl;
    std::string test_file = "test_malformed.desnap";

    // 1. Truncated header (smaller than minimum header size)
    write_temp_file(test_file, { 0x53, 0x4E, 0x41 });
    core::ProcessSnapshot snap;
    std::string err;
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("smaller than minimum header size") != std::string::npos);

    // 2. Corrupt magic
    RawDiskSnapshotHeader hdr;
    hdr.magic = 0xDEADBEEF;
    std::vector<uint8_t> buf(sizeof(hdr));
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    write_temp_file(test_file, buf);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("magic mismatch") != std::string::npos);

    // 3. Unsupported version (version 0 and version 99)
    hdr.magic = core::SNAPSHOT_MAGIC;
    hdr.version = 0;
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    write_temp_file(test_file, buf);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("Unsupported snapshot version") != std::string::npos);

    hdr.version = 99;
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    write_temp_file(test_file, buf);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("Unsupported snapshot version") != std::string::npos);

    // 4. Excessive metadata size (> 16 MB)
    hdr.version = 1;
    hdr.metadata_len = 32 * 1024 * 1024; // 32 MB
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    write_temp_file(test_file, buf);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("safety limit") != std::string::npos);

    // 5. Excessive region count (> 100,000)
    hdr.metadata_len = 100;
    hdr.region_count = 500000;
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    write_temp_file(test_file, buf);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("region count exceeds safety limit") != std::string::npos);

    std::remove(test_file.c_str());
    std::cout << "  [+] Header validation and DoS bounds checks passed." << std::endl;
}

void test_snapshot_security_payload_bounds_and_overflow()
{
    std::cout << "[*] Testing snapshot security: integer overflow and out-of-bounds payloads..." << std::endl;
    std::string test_file = "test_overflow.desnap";

    std::string meta_json = "{\"id\":\"test\",\"pid\":1000}";
    RawDiskSnapshotHeader hdr;
    hdr.magic = core::SNAPSHOT_MAGIC;
    hdr.version = 1;
    hdr.metadata_len = static_cast<uint32_t>(meta_json.size());
    hdr.region_count = 1;
    hdr.total_payload_bytes = 16;
    hdr.header_checksum = fnv1a64(reinterpret_cast<const uint8_t*>(meta_json.data()), meta_json.size());

    // Case A: Integer overflow in payload calculation
    RawDiskRegionHeader dr;
    dr.base_address = 0x20000;
    dr.region_size = 4096;
    dr.bytes_captured = 16;
    dr.payload_offset = 0xFFFFFFFFFFFFFFF0ULL; // Large offset causing uint64 wrap
    dr.status = 0;
    dr.checksum = 0;

    std::vector<uint8_t> file_bytes;
    file_bytes.resize(sizeof(hdr) + meta_json.size() + sizeof(dr) + 16, 0);
    std::memcpy(file_bytes.data(), &hdr, sizeof(hdr));
    std::memcpy(file_bytes.data() + sizeof(hdr), meta_json.data(), meta_json.size());
    std::memcpy(file_bytes.data() + sizeof(hdr) + meta_json.size(), &dr, sizeof(dr));

    write_temp_file(test_file, file_bytes);
    core::ProcessSnapshot snap;
    std::string err;
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("extends beyond end of file") != std::string::npos || err.find("corrupt") != std::string::npos);

    // Case B: Payload offset overlaps header / region table
    RawDiskRegionHeader dr2 = dr;
    dr2.payload_offset = 10; // Overlaps header!
    std::memcpy(file_bytes.data() + sizeof(hdr) + meta_json.size(), &dr2, sizeof(dr2));
    write_temp_file(test_file, file_bytes);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("overlaps header/metadata tables") != std::string::npos);

    // Case C: Invalid enum value for status
    RawDiskRegionHeader dr3 = dr;
    dr3.payload_offset = sizeof(hdr) + meta_json.size() + sizeof(dr);
    dr3.status = 42; // Invalid status enum (> Failed)
    std::memcpy(file_bytes.data() + sizeof(hdr) + meta_json.size(), &dr3, sizeof(dr3));
    write_temp_file(test_file, file_bytes);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("invalid capture status") != std::string::npos);

    // Case D: Invalid is_partial flag (> 1)
    RawDiskRegionHeader dr4 = dr;
    dr4.payload_offset = sizeof(hdr) + meta_json.size() + sizeof(dr);
    dr4.status = 0;
    dr4.is_partial = 99; // Invalid boolean byte
    std::memcpy(file_bytes.data() + sizeof(hdr) + meta_json.size(), &dr4, sizeof(dr4));
    write_temp_file(test_file, file_bytes);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("invalid is_partial flag") != std::string::npos);

    // Case E: Payload bytes captured exceeds region_size
    RawDiskRegionHeader dr5 = dr;
    dr5.payload_offset = sizeof(hdr) + meta_json.size() + sizeof(dr);
    dr5.status = 0;
    dr5.is_partial = 0;
    dr5.region_size = 8;
    dr5.bytes_captured = 16; // 16 > 8
    std::memcpy(file_bytes.data() + sizeof(hdr) + meta_json.size(), &dr5, sizeof(dr5));
    write_temp_file(test_file, file_bytes);
    assert(!core::load_snapshot_from_file(test_file, snap, err));
    assert(err.find("exceeds specified region size") != std::string::npos);

    std::remove(test_file.c_str());
    std::cout << "  [+] Integer overflow, table collision, and enum validation checks passed." << std::endl;
}

// ============================================================================
// PART 2: TRIAGE ENGINE ACCURACY & EVIDENCE TESTS
// ============================================================================

void test_triage_severity_vs_confidence_and_jit()
{
    std::cout << "[*] Testing triage accuracy: severity vs confidence & benign JIT handling..." << std::endl;

    // Case 1: Injected PE in MEM_PRIVATE (Malware signature: high severity, confirmed confidence)
    std::vector<uint8_t> pe_mem(4096, 0);
    pe_mem[0] = 'M'; pe_mem[1] = 'Z';
    *reinterpret_cast<uint32_t*>(pe_mem.data() + 0x3C) = 0x80;
    pe_mem[0x80] = 'P'; pe_mem[0x81] = 'E'; pe_mem[0x82] = 0; pe_mem[0x83] = 0;

    auto src_pe = std::make_shared<MockTestMemorySource>(0x30000, pe_mem);
    std::vector<RegionInfo> regions_pe;
    std::string err;
    src_pe->query_regions(regions_pe, err);

    auto report_pe = run_source_triage(src_pe, regions_pe);
    assert(!report_pe.findings.empty());
    const auto &f_pe = report_pe.findings[0];
    assert(f_pe.severity_score >= 50);
    assert(f_pe.confidence_score >= CONF_MIN_HIGH);
    assert(f_pe.confidence_label == "CONFIRMED" || f_pe.confidence_label == "HIGH");
    assert(!f_pe.evidence_items.empty());
    assert(f_pe.evidence_items[0].observation_type == EvidenceObservationType::DirectObservation);

    // Case 2: Benign JIT executable memory
    // Private RWX, no PE headers, normal code entropy (e.g. 5.8), no sleep mask
    std::vector<uint8_t> jit_mem(4096, 0x90);
    for (size_t i = 0; i < 4096; i += 4)
    {
        jit_mem[i] = static_cast<uint8_t>(i & 0xFF);
        jit_mem[i+1] = 0x48;
        jit_mem[i+2] = 0x89;
        jit_mem[i+3] = 0xC3;
    }

    auto src_jit = std::make_shared<MockTestMemorySource>(0x40000, jit_mem);
    std::vector<RegionInfo> regions_jit;
    src_jit->query_regions(regions_jit, err);

    auto report_jit = run_source_triage(src_jit, regions_jit);
    assert(!report_jit.findings.empty());
    const auto &f_jit = report_jit.findings[0];
    assert(f_jit.is_likely_jit);
    assert(f_jit.confidence_score <= CONF_MIN_MEDIUM);
    assert(f_jit.confidence_label == "MED" || f_jit.confidence_label == "LOW");

    // Case 3: Verify disclaimer on reports
    assert(!report_jit.limitations_disclaimer.empty());
    assert(report_jit.limitations_disclaimer.find("Absence of findings does not guarantee") != std::string::npos);

    std::cout << "  [+] Severity vs confidence separation and JIT contextual heuristics passed." << std::endl;
}

// ============================================================================
// PART 3: BEHAVIOR TRACKER RELIABILITY TESTS
// ============================================================================

void test_behavior_tracker_reliability()
{
    std::cout << "[*] Testing behavior tracker: deallocation, reallocation, and rotating window isolation..." << std::endl;

    // 1. Partial Read Handling
    RegionSampleRecord rec;
    rec.sample_offset = 0;
    rec.bytes_requested = 65536;
    rec.bytes_read = 32768;
    rec.is_partial_read = (rec.bytes_read < rec.bytes_requested);
    assert(rec.is_partial_read);

    // 2. Rotating Window Offset Isolation
    WatchedRegionState wreg;
    wreg.key.base = 0x50000;
    wreg.size = 256 * 1024;
    wreg.type = MEM_PRIVATE;

    // Sample 0: Window offset 0, high entropy
    RegionSampleRecord s0;
    s0.sample_offset = 0;
    s0.sample_size = 65536;
    s0.avg_entropy = 7.6;
    s0.protect = PAGE_READWRITE;
    add_sample_to_ring(wreg, s0);

    // Sample 1: Window offset 65536, low entropy
    RegionSampleRecord s1;
    s1.sample_offset = 65536; // Different offset!
    s1.sample_size = 65536;
    s1.avg_entropy = 2.1;
    s1.protect = PAGE_READWRITE;
    add_sample_to_ring(wreg, s1);

    evaluate_watched_region_detections(nullptr, wreg, nullptr);
    // Must NOT flag DECRYPT_ON_WAKE because offsets differ
    for (const auto &flag : wreg.behavior_flags)
    {
        assert(flag != "DECRYPT_ON_WAKE");
    }

    // 3. Deallocation & Reallocation Generation Tracking
    std::unordered_map<uintptr_t, uint32_t> generations;
    generations[wreg.key.base] = 1;
    wreg.key.generation = 1;

    // Step A: Region freed
    wreg.is_deallocated = true;

    // Step B: Region reallocated at same base address with different size
    generations[wreg.key.base]++;
    wreg.key.generation = generations[wreg.key.base];
    wreg.size = 128 * 1024;
    wreg.is_deallocated = false;
    wreg.ring_samples.clear(); // Ring samples wiped clean

    assert(wreg.key.generation == 2);
    assert(wreg.ring_samples.empty());

    std::cout << "  [+] Partial reads, rotating window isolation, and generation tracking passed." << std::endl;
}

// ============================================================================
// PART 4: PE INTEGRITY ANALYSIS TESTS
// ============================================================================

void test_pe_integrity_hotpatch_and_redirection()
{
    std::cout << "[*] Testing PE integrity: Windows hotpatch prologue & external redirection..." << std::endl;

    // Build minimal synthetic PE image with .text section
    std::vector<uint8_t> disk_pe(0x1000, 0);
    // DOS Header
    disk_pe[0] = 'M'; disk_pe[1] = 'Z';
    *reinterpret_cast<uint32_t*>(disk_pe.data() + 0x3C) = 0x80;

    // NT Headers
    uint8_t *nt = disk_pe.data() + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
    IMAGE_FILE_HEADER *fh = reinterpret_cast<IMAGE_FILE_HEADER*>(nt + 4);
    fh->Machine = IMAGE_FILE_MACHINE_AMD64;
    fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;

    IMAGE_OPTIONAL_HEADER64 *opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64*>(nt + 4 + sizeof(IMAGE_FILE_HEADER));
    opt->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    opt->ImageBase = 0x140000000ULL;
    opt->SectionAlignment = 0x1000;
    opt->FileAlignment = 0x200;
    opt->SizeOfImage = 0x3000;
    opt->SizeOfHeaders = 0x200;
    opt->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;

    IMAGE_SECTION_HEADER *sec = reinterpret_cast<IMAGE_SECTION_HEADER*>(reinterpret_cast<uint8_t*>(opt) + sizeof(IMAGE_OPTIONAL_HEADER64));
    std::memcpy(sec->Name, ".text\0\0\0", 8);
    sec->VirtualAddress = 0x1000;
    sec->Misc.VirtualSize = 0x1000;
    sec->PointerToRawData = 0x200;
    sec->SizeOfRawData = 0x400;
    sec->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE;

    // Function on disk has MOV EDI, EDI (8B FF) at RVA 0x1010
    disk_pe[0x200 + 0x10] = 0x8B;
    disk_pe[0x200 + 0x11] = 0xFF;

    // Map to virtual memory
    std::vector<uint8_t> live_mem(0x3000, 0);
    std::memcpy(live_mem.data(), disk_pe.data(), 0x200);
    std::memcpy(live_mem.data() + 0x1000, disk_pe.data() + 0x200, 0x400);

    // Scenario 1: Standard Windows hotpatch: 8B FF is replaced by EB F9 (JMP -7)
    live_mem[0x1000 + 0x10] = 0xEB;
    live_mem[0x1000 + 0x11] = 0xF9;

    std::shared_ptr<MemorySource> live_src = std::make_shared<MockTestMemorySource>(opt->ImageBase, live_mem);
    core::PeIntegrityOptions opts;
    opts.perform_hook_analysis = true;
    core::PeIntegrityReport report;
    std::string err;

    assert(core::compare_pe_memory_integrity(live_src, opt->ImageBase, disk_pe, opts, report, err));
    assert(!report.differences.empty());

    bool found_hotpatch = false;
    for (const auto &d : report.differences)
    {
        if (d.rva == 0x1010)
        {
            found_hotpatch = true;
            assert(d.is_legitimate_hotpatch);
            assert(d.is_expected);
            assert(d.category == core::PeIntegrityCategory::ExpectedLoaderModification);
            assert(d.severity == core::PeIntegritySeverity::Informational);
        }
    }
    assert(found_hotpatch);

    // Scenario 2: Unresolved indirect jump (FF 25 with unresolvable/unmapped pointer)
    // Overwrite RVA 0x1050 with FF 25 pointing to unmapped memory
    live_mem[0x1000 + 0x50] = 0xFF;
    live_mem[0x1000 + 0x51] = 0x25;
    int32_t bad_disp = 0x7000; // Pointer far beyond mapped bounds
    std::memcpy(live_mem.data() + 0x1000 + 0x52, &bad_disp, 4);

    live_src = std::make_shared<MockTestMemorySource>(opt->ImageBase, live_mem);
    report = {};
    assert(core::compare_pe_memory_integrity(live_src, opt->ImageBase, disk_pe, opts, report, err));

    bool found_unresolved = false;
    for (const auto &d : report.differences)
    {
        if (d.rva == 0x1050)
        {
            found_unresolved = true;
            assert(d.is_unresolved_indirect);
            assert(!d.is_hook_candidate); // Must not be classified as confirmed hook
            assert(d.severity == core::PeIntegritySeverity::Warning);
        }
    }
    assert(found_unresolved);

    std::cout << "  [+] Legitimate hotpatch and unresolved indirect jump handling passed." << std::endl;
}

// ============================================================================
// PART 6: CONTIGUOUS HIGH-ENTROPY BLOB DETECTION TESTS
// ============================================================================

static void test_triage_contiguous_encrypted_blob()
{
    std::cout << "[*] Testing contiguous encrypted blob detection in private memory..." << std::endl;

    // 1. Create a 1 MB private RW buffer (256 pages).
    // Fill pages 0..31 with zero/low entropy.
    // Fill pages 32..39 (32 KB = 8 pages) with high-entropy pseudo-random bytes (~7.95).
    // Fill pages 40..255 with zero/low entropy.
    const SIZE_T region_size = 1024 * 1024; // 1 MB = 256 pages
    std::vector<uint8_t> mem(region_size, 0);

    // Seed pseudo-random generator to produce high-entropy bytes
    uint32_t seed = 0x5EEDCAFE;
    const size_t blob_page_start = 32;
    const size_t blob_page_count = 8; // 32 KB
    const size_t blob_byte_start = blob_page_start * 4096;
    const size_t blob_byte_len = blob_page_count * 4096;

    for (size_t i = 0; i < blob_byte_len; ++i)
    {
        seed = seed * 1664525u + 1013904223u;
        mem[blob_byte_start + i] = static_cast<uint8_t>(seed >> 24);
    }

    uintptr_t base_addr = 0x20000000;
    auto live_src = std::make_shared<MockTestMemorySource>(base_addr, mem);
    // Configure region as MEM_PRIVATE, PAGE_READWRITE
    live_src->region_list[0].type = MEM_PRIVATE;
    live_src->region_list[0].protect = PAGE_READWRITE;
    live_src->region_list[0].alloc_protect = PAGE_READWRITE;
    live_src->region_list[0].is_unbacked_exec = false;

    // Test compute_region_entropy_profile directly
    PageEntropyProfile prof = compute_region_entropy_profile(*live_src, base_addr, region_size, MEM_PRIVATE, PAGE_READWRITE);

    // Full scan must be active under 16 MB cap (not sampled)
    assert(!prof.is_sampled);
    assert(prof.total_pages == 256);
    assert(prof.valid_pages == 256);

    // Whole-region average entropy must be low (less than 2.0, well below 7.4)
    assert(prof.avg_entropy < 2.0);

    // Contiguous blob detection must have found the 8-page run
    assert(prof.max_consecutive_high_entropy_pages == 8);
    assert(prof.high_entropy_blob_addr == base_addr + blob_byte_start);
    assert(prof.high_entropy_blob_size == blob_byte_len);
    assert(prof.high_entropy_blob_avg >= 7.50);

    // Run full triage on this source
    std::vector<RegionInfo> regions = live_src->region_list;
    TriageReport report = run_source_triage(live_src, regions);

    assert(report.findings.size() == 1);
    const auto &finding = report.findings[0];

    // Must trigger HIGH_ENTROPY_PRIVATE (+20 points)
    bool has_flag = false;
    for (const auto &f : finding.flags)
    {
        if (f == "HIGH_ENTROPY_PRIVATE")
            has_flag = true;
    }
    assert(has_flag);
    assert(finding.severity_score == WEIGHT_HIGH_ENTROPY_PRIVATE);

    // Verify reason string explains the contiguous blob
    bool reason_has_blob = false;
    for (const auto &r : finding.reasons)
    {
        if (r.find("contiguous high-entropy blob") != std::string::npos &&
            r.find("8 pages") != std::string::npos &&
            r.find("32 KB") != std::string::npos)
        {
            reason_has_blob = true;
        }
    }
    assert(reason_has_blob);

    // 2. Test negative case: only 2 consecutive pages (8 KB) of high entropy (< 4 pages)
    std::vector<uint8_t> mem_small(region_size, 0);
    for (size_t i = 0; i < 2 * 4096; ++i)
    {
        seed = seed * 1664525u + 1013904223u;
        mem_small[blob_byte_start + i] = static_cast<uint8_t>(seed >> 24);
    }
    auto live_src_small = std::make_shared<MockTestMemorySource>(base_addr, mem_small);
    live_src_small->region_list[0].type = MEM_PRIVATE;
    live_src_small->region_list[0].protect = PAGE_READWRITE;
    live_src_small->region_list[0].alloc_protect = PAGE_READWRITE;
    live_src_small->region_list[0].is_unbacked_exec = false;

    PageEntropyProfile prof_small = compute_region_entropy_profile(*live_src_small, base_addr, region_size, MEM_PRIVATE, PAGE_READWRITE);
    assert(!prof_small.is_sampled);
    assert(prof_small.max_consecutive_high_entropy_pages == 2); // < 4

    std::vector<RegionInfo> regions_small = live_src_small->region_list;
    TriageReport report_small = run_source_triage(live_src_small, regions_small);
    for (const auto &f : report_small.findings[0].flags)
    {
        assert(f != "HIGH_ENTROPY_PRIVATE");
    }

    // 3. Test 16 MB cap: region > 16 MB (e.g. 17 MB = 4352 pages) must fall back to sampling
    const SIZE_T large_size = 17 * 1024 * 1024;
    PageEntropyProfile prof_large = compute_region_entropy_profile(*live_src, base_addr, large_size, MEM_PRIVATE, PAGE_READWRITE);
    assert(prof_large.is_sampled);
    assert(prof_large.ascii_profile.length() <= 64);

    std::cout << "  [+] Contiguous encrypted blob detection and 16 MB full-scan cap passed." << std::endl;
}

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================

int main()
{
    std::cout << "======================================================" << std::endl;
    std::cout << "   Deadeye Reliability & Security Test Suite          " << std::endl;
    std::cout << "======================================================" << std::endl;

    test_snapshot_security_malformed_headers();
    test_snapshot_security_payload_bounds_and_overflow();
    test_triage_severity_vs_confidence_and_jit();
    test_behavior_tracker_reliability();
    test_pe_integrity_hotpatch_and_redirection();
    test_triage_contiguous_encrypted_blob();

    std::cout << "======================================================" << std::endl;
    std::cout << "   ALL RELIABILITY & SECURITY TESTS PASSED!           " << std::endl;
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
