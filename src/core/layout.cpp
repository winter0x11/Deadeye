// src/core/layout.cpp
// Deadeye Defensive Triage Memory Layout Enumeration & Allocation Grouping Implementation

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "core/layout.hpp"
#include "core/util.hpp"

#include <tlhelp32.h>
#include <psapi.h>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <map>
#include <cstring>
#include <cctype>

namespace core {

bool MemoryRegion::is_executable() const
{
    return is_executable_protect(protect);
}

bool MemoryRegion::is_readable() const
{
    if (state != MEM_COMMIT) return false;
    if ((protect & PAGE_NOACCESS) != 0 || (protect & PAGE_GUARD) != 0) return false;
    DWORD base = protect & 0xFF;
    return base != 0;
}

bool MemoryRegion::is_writable() const
{
    DWORD base = protect & 0xFF;
    return base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool AllocationGroup::is_any_executable() const
{
    for (const auto &r : regions)
    {
        if (r.is_executable()) return true;
    }
    return false;
}

bool AllocationGroup::is_all_private() const
{
    if (regions.empty()) return false;
    for (const auto &r : regions)
    {
        if (r.state != MEM_FREE && r.type != MEM_PRIVATE)
        {
            return false;
        }
    }
    return true;
}

bool AllocationGroup::are_regions_contiguous() const
{
    if (regions.size() <= 1) return true;
    for (size_t i = 1; i < regions.size(); ++i)
    {
        uintptr_t prev_end = regions[i - 1].base_address + regions[i - 1].region_size;
        if (regions[i].base_address != prev_end)
        {
            return false;
        }
    }
    return true;
}

size_t AllocationGroup::count_committed() const
{
    size_t c = 0;
    for (const auto &r : regions) if (r.is_committed()) c++;
    return c;
}

size_t AllocationGroup::count_reserved() const
{
    size_t c = 0;
    for (const auto &r : regions) if (r.is_reserved()) c++;
    return c;
}

// ============================================================================
// PART 1: Address Space Enumeration (VirtualQueryEx Loop)
// ============================================================================

bool enumerate_address_space(
    HANDLE proc,
    std::vector<MemoryRegion> &out_regions,
    std::string &out_err)
{
    out_regions.clear();
    out_err.clear();

    if (proc == nullptr || proc == INVALID_HANDLE_VALUE)
    {
        out_err = "Invalid process handle provided for address space enumeration";
        return false;
    }

    SYSTEM_INFO sys_info = {};
    GetNativeSystemInfo(&sys_info);
    uintptr_t max_address = reinterpret_cast<uintptr_t>(sys_info.lpMaximumApplicationAddress);
    if (max_address == 0)
    {
        max_address = (sizeof(void*) == 8) ? 0x7FFFFFFEFFFFULL : 0x7FFFFFFFULL;
    }

    uintptr_t current_addr = 0;
    MEMORY_BASIC_INFORMATION mbi = {};

    while (current_addr <= max_address)
    {
        std::memset(&mbi, 0, sizeof(mbi));
        SIZE_T q = VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(current_addr), &mbi, sizeof(mbi));
        if (q == 0)
        {
            DWORD err = GetLastError();
            // ERROR_INVALID_PARAMETER signals reaching end of virtual address space
            if (err == ERROR_INVALID_PARAMETER)
            {
                break;
            }
            if (out_regions.empty())
            {
                out_err = "VirtualQueryEx failed: " + format_win32_error(err);
                return false;
            }
            // End cleanly instead of spinning on failing call
            break;
        }

        uintptr_t base_addr = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        SIZE_T reg_size = mbi.RegionSize;

        // Defensive check: break if region size is zero to prevent infinite loop
        if (reg_size == 0)
        {
            break;
        }

        MemoryRegion reg;
        reg.base_address = base_addr;
        reg.allocation_base = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        reg.region_size = reg_size;
        reg.state = mbi.State;
        reg.protect = mbi.Protect;
        reg.allocation_protect = mbi.AllocationProtect;
        reg.type = mbi.Type;

        out_regions.push_back(reg);

        // Advance to next region with overflow protection for 32-bit and 64-bit limits
        uintptr_t next_addr = base_addr + reg_size;
        if (next_addr <= current_addr || next_addr < base_addr)
        {
            // Address space wrapped around 32-bit or 64-bit boundary
            break;
        }
        current_addr = next_addr;
    }

    return true;
}

// ============================================================================
// PART 2: Allocation Groups
// ============================================================================

std::vector<AllocationGroup> group_by_allocation_base(
    const std::vector<MemoryRegion> &regions)
{
    std::vector<AllocationGroup> groups;
    if (regions.empty()) return groups;

    // Use a map to group regions by their AllocationBase while preserving allocation order
    std::vector<uintptr_t> group_order;
    std::map<uintptr_t, size_t> base_to_index;

    for (const auto &r : regions)
    {
        uintptr_t key = (r.allocation_base != 0) ? r.allocation_base : r.base_address;
        auto it = base_to_index.find(key);
        if (it == base_to_index.end())
        {
            size_t idx = groups.size();
            base_to_index[key] = idx;
            group_order.push_back(key);

            AllocationGroup g;
            g.allocation_base = key;
            g.total_size = r.region_size;
            g.regions.push_back(r);
            groups.push_back(std::move(g));
        }
        else
        {
            size_t idx = it->second;
            groups[idx].regions.push_back(r);
            groups[idx].total_size += r.region_size;
        }
    }

    // Sort regions within each group by BaseAddress
    for (auto &g : groups)
    {
        std::sort(g.regions.begin(), g.regions.end(),
            [](const MemoryRegion &a, const MemoryRegion &b) {
                return a.base_address < b.base_address;
            });
    }

    return groups;
}

// ============================================================================
// Process Layout Enumeration with Minimum Access Rights & RAII
// ============================================================================

static std::string query_process_name_by_pid(DWORD pid)
{
    std::string name;
    ScopedHandle hSnap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (hSnap.is_valid())
    {
        PROCESSENTRY32W pe = {};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe))
        {
            do
            {
                if (pe.th32ProcessID == pid)
                {
                    char nb[MAX_PATH] = {};
                    WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nb, sizeof(nb), nullptr, nullptr);
                    name = nb;
                    break;
                }
            } while (Process32NextW(hSnap, &pe));
        }
    }
    return name;
}

bool enumerate_process_layout(
    DWORD pid,
    std::vector<MemoryRegion> &out_regions,
    std::vector<AllocationGroup> &out_groups,
    std::string &out_process_name,
    std::string &out_err)
{
    out_regions.clear();
    out_groups.clear();
    out_err.clear();

    out_process_name = query_process_name_by_pid(pid);

    // Open process with minimum required access rights (PROCESS_QUERY_INFORMATION)
    ScopedHandle hProc(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!hProc.is_valid())
    {
        // Fallback to PROCESS_QUERY_LIMITED_INFORMATION
        hProc.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    }

    if (!hProc.is_valid())
    {
        DWORD err = GetLastError();
        out_err = "[SKIP] Process " + std::to_string(pid) +
                  (out_process_name.empty() ? "" : " (" + out_process_name + ")") +
                  ": OpenProcess failed: " + format_win32_error(err) +
                  " (Win32 error " + std::to_string(err) + ") - protected or inaccessible process.";
        return false;
    }

    if (!enumerate_address_space(hProc, out_regions, out_err))
    {
        return false;
    }

    out_groups = group_by_allocation_base(out_regions);
    return true;
}

// ============================================================================
// Output Formatting (Table & JSON)
// ============================================================================

static std::string state_to_string(DWORD state)
{
    if (state == MEM_COMMIT) return "COMMIT";
    if (state == MEM_RESERVE) return "RESERVE";
    if (state == MEM_FREE) return "FREE";
    return "UNKNOWN";
}

std::string format_layout_table(
    DWORD pid,
    const std::string &process_name,
    const std::vector<MemoryRegion> &regions,
    const std::vector<AllocationGroup> &groups,
    const LayoutFilterOptions &filters)
{
    std::ostringstream ss;
    SIZE_T total_bytes = 0;
    size_t match_regions = 0;

    for (const auto &r : regions)
    {
        if (filters.executable_only && !r.is_executable()) continue;
        if (filters.private_only && !r.is_private()) continue;
        total_bytes += r.region_size;
        match_regions++;
    }

    ss << "===================================================================================================\n";
    ss << " Address Space Layout for PID " << pid;
    if (!process_name.empty()) ss << " (" << process_name << ")";
    ss << "\n";
    ss << " Regions: " << match_regions << " / " << regions.size()
       << " | Allocation Groups: " << groups.size()
       << " | Memory Shown: " << fmt_size_short(total_bytes) << "\n";
    if (filters.executable_only || filters.private_only)
    {
        ss << " Active Filters: "
           << (filters.executable_only ? "[Executable Only] " : "")
           << (filters.private_only ? "[Private Memory Only] " : "") << "\n";
    }
    ss << "===================================================================================================\n";
    ss << " Address            Size       State   Type   Protect Group Base         Flags\n";
    ss << "---------------------------------------------------------------------------------------------------\n";

    for (const auto &r : regions)
    {
        if (filters.executable_only && !r.is_executable()) continue;
        if (filters.private_only && !r.is_private()) continue;

        char addr_buf[32];
        std::snprintf(addr_buf, sizeof(addr_buf), "0x%016llX", static_cast<unsigned long long>(r.base_address));
        char alloc_buf[32];
        std::snprintf(alloc_buf, sizeof(alloc_buf), "0x%016llX", static_cast<unsigned long long>(r.allocation_base));

        std::string flags;
        if (r.is_executable()) flags += "Exec ";
        if (r.is_private()) flags += "Priv ";
        if (r.is_writable()) flags += "Write ";

        char row[512];
        std::snprintf(row, sizeof(row), " %-18s %-10s %-7s %-6s %-7s %-18s %s",
                      addr_buf,
                      fmt_size_short(r.region_size).c_str(),
                      state_to_string(r.state).c_str(),
                      type_short(r.type).c_str(),
                      prot_short(r.protect).c_str(),
                      alloc_buf,
                      flags.c_str());
        ss << row << "\n";
    }

    ss << "===================================================================================================\n";
    ss << " Allocation Groups Summary (" << groups.size() << " total groups):\n";
    ss << " Group Base         Total Size Regions State    Type   Properties\n";
    ss << "---------------------------------------------------------------------------------------------------\n";

    size_t shown_groups = 0;
    for (const auto &g : groups)
    {
        if (filters.executable_only && !g.is_any_executable()) continue;
        if (filters.private_only && !g.is_all_private()) continue;

        char alloc_buf[32];
        std::snprintf(alloc_buf, sizeof(alloc_buf), "0x%016llX", static_cast<unsigned long long>(g.allocation_base));

        std::string props;
        if (g.are_regions_contiguous()) props += "Contiguous ";
        if (g.is_any_executable()) props += "Executable ";
        if (g.is_all_private()) props += "All-Private ";

        std::string primary_type = !g.regions.empty() ? type_short(g.regions[0].type) : "UNK";
        std::string primary_state = (g.count_committed() > 0) ? "COMMIT" : "RESERVE";

        char grow[512];
        std::snprintf(grow, sizeof(grow), " %-18s %-10s %-7zu %-8s %-6s %s",
                      alloc_buf,
                      fmt_size_short(g.total_size).c_str(),
                      g.regions.size(),
                      primary_state.c_str(),
                      primary_type.c_str(),
                      props.c_str());
        ss << grow << "\n";
        shown_groups++;
    }

    ss << "===================================================================================================\n";
    ss << " Displayed " << shown_groups << " allocation group(s).\n";
    return ss.str();
}

std::string export_layout_json(
    DWORD pid,
    const std::string &process_name,
    const std::vector<MemoryRegion> &regions,
    const std::vector<AllocationGroup> &groups,
    const LayoutFilterOptions &filters,
    bool pretty)
{
    std::string nl = pretty ? "\n" : "";
    std::string ind1 = pretty ? "  " : "";
    std::string ind2 = pretty ? "    " : "";
    std::string ind3 = pretty ? "      " : "";

    std::ostringstream ss;
    ss << "{" << nl;
    ss << ind1 << "\"pid\": " << pid << "," << nl;
    ss << ind1 << "\"process_name\": \"" << escape_json(process_name) << "\"," << nl;
    ss << ind1 << "\"filters\": {" << nl;
    ss << ind2 << "\"executable_only\": " << (filters.executable_only ? "true" : "false") << "," << nl;
    ss << ind2 << "\"private_only\": " << (filters.private_only ? "true" : "false") << nl;
    ss << ind1 << "}," << nl;

    // Filtered regions
    std::vector<const MemoryRegion*> matched_regions;
    for (const auto &r : regions)
    {
        if (filters.executable_only && !r.is_executable()) continue;
        if (filters.private_only && !r.is_private()) continue;
        matched_regions.push_back(&r);
    }

    ss << ind1 << "\"region_count\": " << matched_regions.size() << "," << nl;
    ss << ind1 << "\"regions\": [" << nl;
    for (size_t i = 0; i < matched_regions.size(); ++i)
    {
        const auto &r = *matched_regions[i];
        ss << ind2 << "{" << nl;
        ss << ind3 << "\"base_address\": \"" << to_hex_string(r.base_address) << "\"," << nl;
        ss << ind3 << "\"allocation_base\": \"" << to_hex_string(r.allocation_base) << "\"," << nl;
        ss << ind3 << "\"region_size\": " << r.region_size << "," << nl;
        ss << ind3 << "\"state\": \"" << state_to_string(r.state) << "\"," << nl;
        ss << ind3 << "\"protect\": \"" << prot_full(r.protect) << "\"," << nl;
        ss << ind3 << "\"allocation_protect\": \"" << prot_full(r.allocation_protect) << "\"," << nl;
        ss << ind3 << "\"type\": \"" << type_full(r.type) << "\"," << nl;
        ss << ind3 << "\"is_executable\": " << (r.is_executable() ? "true" : "false") << "," << nl;
        ss << ind3 << "\"is_private\": " << (r.is_private() ? "true" : "false") << nl;
        ss << ind2 << "}" << (i + 1 < matched_regions.size() ? "," : "") << nl;
    }
    ss << ind1 << "]," << nl;

    // Filtered allocation groups
    std::vector<const AllocationGroup*> matched_groups;
    for (const auto &g : groups)
    {
        if (filters.executable_only && !g.is_any_executable()) continue;
        if (filters.private_only && !g.is_all_private()) continue;
        matched_groups.push_back(&g);
    }

    ss << ind1 << "\"group_count\": " << matched_groups.size() << "," << nl;
    ss << ind1 << "\"allocation_groups\": [" << nl;
    for (size_t i = 0; i < matched_groups.size(); ++i)
    {
        const auto &g = *matched_groups[i];
        ss << ind2 << "{" << nl;
        ss << ind3 << "\"allocation_base\": \"" << to_hex_string(g.allocation_base) << "\"," << nl;
        ss << ind3 << "\"total_size\": " << g.total_size << "," << nl;
        ss << ind3 << "\"region_count\": " << g.regions.size() << "," << nl;
        ss << ind3 << "\"is_any_executable\": " << (g.is_any_executable() ? "true" : "false") << "," << nl;
        ss << ind3 << "\"is_all_private\": " << (g.is_all_private() ? "true" : "false") << "," << nl;
        ss << ind3 << "\"are_regions_contiguous\": " << (g.are_regions_contiguous() ? "true" : "false") << nl;
        ss << ind2 << "}" << (i + 1 < matched_groups.size() ? "," : "") << nl;
    }
    ss << ind1 << "]" << nl;
    ss << "}";

    return ss.str();
}

// ============================================================================
// PART 4: CLI Execution Helper
// ============================================================================

int execute_cli_layout(
    const std::string &target_spec,
    const LayoutFilterOptions &filters,
    bool json_output)
{
    std::vector<DWORD> target_pids;

    // Try parsing as numeric PID
    DWORD numeric_pid = 0;
    if (parse_pid_string(target_spec, numeric_pid) && numeric_pid != 0)
    {
        target_pids.push_back(numeric_pid);
    }
    else
    {
        // Search by process name
        std::string query_name = target_spec;
        std::string lower_query = query_name;
        for (char &c : lower_query) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

        ScopedHandle hSnap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if (hSnap.is_valid())
        {
            PROCESSENTRY32W pe = {};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hSnap, &pe))
            {
                do
                {
                    char nb[MAX_PATH] = {};
                    WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nb, sizeof(nb), nullptr, nullptr);
                    std::string pe_name = nb;
                    std::string lower_pe = pe_name;
                    for (char &c : lower_pe) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

                    // Match exact name, with or without .exe, or substring
                    if (lower_pe == lower_query ||
                        lower_pe == lower_query + ".exe" ||
                        lower_pe.find(lower_query) != std::string::npos)
                    {
                        target_pids.push_back(pe.th32ProcessID);
                    }
                } while (Process32NextW(hSnap, &pe));
            }
        }
    }

    if (target_pids.empty())
    {
        std::cerr << "[-] Error: Could not resolve target process specification '" << target_spec << "'.\n";
        return 1;
    }

    int success_count = 0;
    for (DWORD pid : target_pids)
    {
        std::vector<MemoryRegion> regions;
        std::vector<AllocationGroup> groups;
        std::string proc_name;
        std::string err;

        if (!enumerate_process_layout(pid, regions, groups, proc_name, err))
        {
            // Log skip reason and continue with remaining processes (Constraint 3)
            std::cerr << err << "\n";
            continue;
        }

        if (json_output)
        {
            std::cout << export_layout_json(pid, proc_name, regions, groups, filters, true) << "\n";
        }
        else
        {
            std::cout << format_layout_table(pid, proc_name, regions, groups, filters) << "\n";
        }
        success_count++;
    }

    return (success_count > 0 || !target_pids.empty()) ? 0 : 1;
}

} // namespace core
