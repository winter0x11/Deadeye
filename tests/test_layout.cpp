// tests/test_layout.cpp
// Unit tests for Deadeye Virtual Memory Layout Enumeration, Allocation Grouping & Finding Structure

#include "core/layout.hpp"
#include "core/finding.hpp"
#include "core/pattern.hpp"
#include "core/snapshot.hpp"
#include "core/util.hpp"

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

void test_pure_logic_grouping()
{
    std::cout << "[*] Testing pure logic grouping by AllocationBase..." << std::endl;

    std::vector<core::MemoryRegion> regions;

    // Group 1: 0x10000000 - Contiguous, 3 regions, all private, 1 executable
    core::MemoryRegion r1;
    r1.base_address = 0x10000000;
    r1.allocation_base = 0x10000000;
    r1.region_size = 0x1000; // 4 KB
    r1.state = MEM_COMMIT;
    r1.protect = PAGE_READWRITE;
    r1.type = MEM_PRIVATE;

    core::MemoryRegion r2;
    r2.base_address = 0x10001000;
    r2.allocation_base = 0x10000000;
    r2.region_size = 0x2000; // 8 KB
    r2.state = MEM_COMMIT;
    r2.protect = PAGE_EXECUTE_READ; // Executable
    r2.type = MEM_PRIVATE;

    core::MemoryRegion r3;
    r3.base_address = 0x10003000;
    r3.allocation_base = 0x10000000;
    r3.region_size = 0x1000; // 4 KB
    r3.state = MEM_COMMIT;
    r3.protect = PAGE_READONLY;
    r3.type = MEM_PRIVATE;

    // Group 2: 0x20000000 - Discontiguous (gap between r4 and r5), image backed
    core::MemoryRegion r4;
    r4.base_address = 0x20000000;
    r4.allocation_base = 0x20000000;
    r4.region_size = 0x1000;
    r4.state = MEM_COMMIT;
    r4.protect = PAGE_READONLY;
    r4.type = MEM_IMAGE;

    core::MemoryRegion r5;
    r5.base_address = 0x20004000; // Gap of 0x3000!
    r5.allocation_base = 0x20000000;
    r5.region_size = 0x1000;
    r5.state = MEM_COMMIT;
    r5.protect = PAGE_READONLY;
    r5.type = MEM_IMAGE;

    // Group 3: 0x30000000 - Reserved singleton
    core::MemoryRegion r6;
    r6.base_address = 0x30000000;
    r6.allocation_base = 0x30000000;
    r6.region_size = 0x10000; // 64 KB
    r6.state = MEM_RESERVE;
    r6.protect = PAGE_NOACCESS;
    r6.type = MEM_PRIVATE;

    regions.push_back(r1);
    regions.push_back(r2);
    regions.push_back(r3);
    regions.push_back(r4);
    regions.push_back(r5);
    regions.push_back(r6);

    auto groups = core::group_by_allocation_base(regions);
    assert(groups.size() == 3);

    // Verify Group 1
    assert(groups[0].allocation_base == 0x10000000);
    assert(groups[0].regions.size() == 3);
    assert(groups[0].total_size == 0x4000); // 4KB + 8KB + 4KB = 16KB
    assert(groups[0].are_regions_contiguous());
    assert(groups[0].is_any_executable());
    assert(groups[0].is_all_private());
    assert(groups[0].count_committed() == 3);
    assert(groups[0].count_reserved() == 0);

    // Verify Group 2
    assert(groups[1].allocation_base == 0x20000000);
    assert(groups[1].regions.size() == 2);
    assert(groups[1].total_size == 0x2000);
    assert(!groups[1].are_regions_contiguous()); // Discontiguous!
    assert(!groups[1].is_any_executable());
    assert(!groups[1].is_all_private()); // MEM_IMAGE!

    // Verify Group 3
    assert(groups[2].allocation_base == 0x30000000);
    assert(groups[2].regions.size() == 1);
    assert(groups[2].total_size == 0x10000);
    assert(groups[2].are_regions_contiguous());
    assert(!groups[2].is_any_executable());
    assert(groups[2].is_all_private());
    assert(groups[2].count_committed() == 0);
    assert(groups[2].count_reserved() == 1);

    std::cout << "  [+] Pure logic grouping by AllocationBase passed." << std::endl;
}

void test_finding_rules_and_validation()
{
    std::cout << "[*] Testing Finding structure invariants and rule enforcement..." << std::endl;

    // Rule match or signature can be Confirmed
    core::Finding f_pattern;
    f_pattern.finding_id = core::generate_finding_id();
    f_pattern.check_name = "pattern_match";
    f_pattern.category = core::FindingCategory::Confirmed;
    f_pattern.severity = core::FindingSeverity::Info;
    f_pattern.confidence = core::FindingConfidence::High;
    assert(f_pattern.validate());

    core::Finding f_sig;
    f_sig.finding_id = core::generate_finding_id();
    f_sig.check_name = "debugger_signature";
    f_sig.category = core::FindingCategory::Confirmed;
    f_sig.severity = core::FindingSeverity::Medium;
    f_sig.confidence = core::FindingConfidence::High;
    assert(f_sig.validate());

    // Layout, permissions, or entropy alone CANNOT be Confirmed
    core::Finding f_layout;
    f_layout.finding_id = core::generate_finding_id();
    f_layout.check_name = "layout_anomaly";
    f_layout.category = core::FindingCategory::Confirmed;
    assert(!f_layout.validate()); // validate() returns false!

    f_layout.enforce_rules();
    assert(f_layout.category == core::FindingCategory::Indicator); // Downgraded to Indicator!
    assert(!f_layout.evidence.empty());
    assert(f_layout.validate()); // Now passes validation as Indicator

    core::Finding f_entropy;
    f_entropy.finding_id = core::generate_finding_id();
    f_entropy.check_name = "high_entropy_blob";
    f_entropy.category = core::FindingCategory::Confirmed;
    assert(!f_entropy.validate());

    f_entropy.enforce_rules();
    assert(f_entropy.category == core::FindingCategory::Indicator);
    assert(f_entropy.validate());

    core::Finding f_perm;
    f_perm.finding_id = core::generate_finding_id();
    f_perm.check_name = "rwx_permission";
    f_perm.category = core::FindingCategory::Confirmed;
    assert(!f_perm.validate());

    f_perm.enforce_rules();
    assert(f_perm.category == core::FindingCategory::Indicator);
    assert(f_perm.validate());

    std::cout << "  [+] Finding invariant checks and rule enforcement passed." << std::endl;
}

void test_finding_serialization()
{
    std::cout << "[*] Testing Finding human-readable and JSON serialization..." << std::endl;

    core::Finding f;
    f.finding_id = "FIND-0042";
    f.check_name = "pattern_match";
    f.pid = 1337;
    f.process_name = "victim.exe";
    f.region_base = 0x7FFF00001000ULL;
    f.allocation_base = 0x7FFF00000000ULL;
    f.size = 0x1000;
    f.match_address = 0x7FFF00001050ULL;
    f.protect = PAGE_EXECUTE_READWRITE;
    f.type = MEM_PRIVATE;
    f.category = core::FindingCategory::Confirmed;
    f.severity = core::FindingSeverity::High;
    f.confidence = core::FindingConfidence::High;
    f.explanation = "Detected malicious shellcode stub.";
    f.evidence.push_back("Pattern hit at 0x7FFF00001050");
    f.evidence.push_back("PAGE_EXECUTE_READWRITE in private allocation");

    // Human-readable text
    std::string text = core::format_finding_text(f);
    assert(text.find("FIND-0042") != std::string::npos);
    assert(text.find("pattern_match") != std::string::npos);
    assert(text.find("confirmed") != std::string::npos);
    assert(text.find("victim.exe") != std::string::npos);
    assert(text.find("Detected malicious shellcode stub.") != std::string::npos);

    // Human-readable table
    std::vector<core::Finding> list = { f };
    std::string table = core::format_findings_table(list);
    assert(table.find("FIND-0042") != std::string::npos);
    assert(table.find("confirmed") != std::string::npos);
    assert(table.find("1337") != std::string::npos);

    // JSON export
    std::string json_single = core::export_finding_json(f, true);
    assert(json_single.find("\"finding_id\": \"FIND-0042\"") != std::string::npos);
    assert(json_single.find("\"check_name\": \"pattern_match\"") != std::string::npos);
    assert(json_single.find("\"category\": \"confirmed\"") != std::string::npos);
    assert(json_single.find("\"pid\": 1337") != std::string::npos);
    assert(json_single.find("\"evidence\": [") != std::string::npos);

    std::string json_multi = core::export_findings_json(list, true);
    assert(json_multi.find("\"findings_count\": 1") != std::string::npos);
    assert(json_multi.find("\"FIND-0042\"") != std::string::npos);

    std::cout << "  [+] Finding serialization passed." << std::endl;
}

void test_pattern_match_migration()
{
    std::cout << "[*] Testing pattern match Finding migration..." << std::endl;

    PatternMatchResult pm;
    pm.match_address = 0x00401000;
    pm.region_base = 0x00400000;
    pm.region_size = 0x10000;
    pm.protect = PAGE_EXECUTE_READ;
    pm.type = MEM_IMAGE;
    pm.preview_hex = "48 89 5C 24";
    pm.preview_ascii = "H.$.";

    core::Finding f = pm.to_finding(4567, "test.exe");
    assert(f.check_name == "pattern_match");
    assert(f.category == core::FindingCategory::Confirmed);
    assert(f.pid == 4567);
    assert(f.process_name == "test.exe");
    assert(f.match_address == 0x00401000);
    assert(f.region_base == 0x00400000);
    assert(f.size == 0x10000);
    assert(f.validate());

    PatternMatchResult rt = PatternMatchResult::from_finding(f);
    assert(rt.match_address == pm.match_address);
    assert(rt.region_base == pm.region_base);
    assert(rt.region_size == pm.region_size);
    assert(rt.preview_hex == pm.preview_hex);

    std::cout << "  [+] Pattern match Finding migration passed." << std::endl;
}

void test_snapshot_diff_migration()
{
    std::cout << "[*] Testing snapshot diff Finding migration..." << std::endl;

    core::ProcessSnapshot snap_a;
    snap_a.metadata.id = "snap1";
    snap_a.metadata.pid = 999;
    snap_a.metadata.process_name = "test_target.exe";

    core::ProcessSnapshot snap_b = snap_a;
    snap_b.metadata.id = "snap2";

    // Region in A that gets modified in B
    core::SnapshotRegion r_mod_a;
    r_mod_a.base_address = 0x50000000;
    r_mod_a.region_size = 4096;
    r_mod_a.protect = PAGE_READWRITE;
    r_mod_a.type = MEM_PRIVATE;
    r_mod_a.data.assign(4096, 0x00);

    core::SnapshotRegion r_mod_b = r_mod_a;
    r_mod_b.protect = PAGE_EXECUTE_READWRITE; // RWX transition!
    r_mod_b.data[10] = 0xCC; // INT3 patch

    snap_a.regions.push_back(r_mod_a);
    snap_b.regions.push_back(r_mod_b);

    core::SnapshotCompareReport report;
    std::string err;
    assert(core::compare_snapshots(snap_a, snap_b, report, err));
    assert(report.count_modified_regions == 1);
    assert(!report.findings.empty());

    const auto &f = report.findings[0];
    assert(f.check_name == "snapshot_diff_modified");
    assert(f.category == core::FindingCategory::Indicator); // RWX transition is Indicator
    assert(f.severity == core::FindingSeverity::High);
    assert(f.region_base == 0x50000000);
    assert(f.validate());

    std::cout << "  [+] Snapshot diff Finding migration passed." << std::endl;
}

void test_live_process_layout()
{
    std::cout << "[*] Testing live process layout enumeration (self scan)..." << std::endl;

    DWORD my_pid = GetCurrentProcessId();
    std::vector<core::MemoryRegion> regions;
    std::vector<core::AllocationGroup> groups;
    std::string proc_name;
    std::string err;

    bool ok = core::enumerate_process_layout(my_pid, regions, groups, proc_name, err);
    assert(ok);
    assert(!regions.empty());
    assert(!groups.size() == 0);
    assert(!proc_name.empty());

    // Verify layout filters
    core::LayoutFilterOptions opt_exec;
    opt_exec.executable_only = true;
    std::string table_exec = core::format_layout_table(my_pid, proc_name, regions, groups, opt_exec);
    assert(table_exec.find("Address Space Layout") != std::string::npos);

    std::string json_out = core::export_layout_json(my_pid, proc_name, regions, groups, opt_exec, true);
    assert(json_out.find("\"pid\":") != std::string::npos);
    assert(json_out.find("\"regions\":") != std::string::npos);
    assert(json_out.find("\"allocation_groups\":") != std::string::npos);

    std::cout << "  [+] Enumerated " << regions.size() << " regions and "
              << groups.size() << " allocation groups for PID " << my_pid << " (" << proc_name << ")." << std::endl;

    // Inaccessible / protected process test (PID 4 = System, or non-existent PID)
    std::cout << "[*] Testing inaccessible / protected process handling (PID 4)..." << std::endl;
    std::vector<core::MemoryRegion> prot_regions;
    std::vector<core::AllocationGroup> prot_groups;
    std::string prot_name;
    std::string prot_err;

    // Must not crash, must return false and log clear skip reason
    bool prot_ok = core::enumerate_process_layout(4, prot_regions, prot_groups, prot_name, prot_err);
    assert(!prot_ok);
    assert(!prot_err.empty());
    assert(prot_err.find("[SKIP]") != std::string::npos || prot_err.find("failed") != std::string::npos);
    std::cout << "  [+] Protected process correctly skipped with message: " << prot_err << std::endl;
}

int main()
{
    std::cout << "========================================" << std::endl;
    std::cout << " Deadeye Layout & Finding Test Suite" << std::endl;
    std::cout << "========================================" << std::endl;

    test_pure_logic_grouping();
    test_finding_rules_and_validation();
    test_finding_serialization();
    test_pattern_match_migration();
    test_snapshot_diff_migration();
    test_live_process_layout();

    std::cout << "\n[ALL TESTS PASSED SUCCESSFULLY]" << std::endl;
    return 0;
}
