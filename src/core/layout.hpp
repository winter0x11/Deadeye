// src/core/layout.hpp
// Deadeye Defensive Triage Memory Layout Enumeration & Allocation Grouping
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

// RAII Handle Wrapper for safe automatic resource cleanup
class ScopedHandle
{
private:
    HANDLE m_handle = nullptr;

public:
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE h) : m_handle(h) {}
    ~ScopedHandle()
    {
        reset();
    }

    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;

    ScopedHandle(ScopedHandle &&other) noexcept : m_handle(other.m_handle)
    {
        other.m_handle = nullptr;
    }

    ScopedHandle &operator=(ScopedHandle &&other) noexcept
    {
        if (this != &other)
        {
            reset();
            m_handle = other.m_handle;
            other.m_handle = nullptr;
        }
        return *this;
    }

    HANDLE get() const { return m_handle; }
    operator HANDLE() const { return m_handle; }
    bool is_valid() const { return m_handle != nullptr && m_handle != INVALID_HANDLE_VALUE; }

    void reset(HANDLE h = nullptr)
    {
        if (m_handle != nullptr && m_handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(m_handle);
        }
        m_handle = h;
    }
};

// Represents an individual virtual memory page region recorded from VirtualQueryEx
struct MemoryRegion
{
    uintptr_t base_address = 0;
    uintptr_t allocation_base = 0;
    SIZE_T region_size = 0;
    DWORD state = 0;                // MEM_COMMIT, MEM_RESERVE, MEM_FREE
    DWORD protect = 0;              // PAGE_READWRITE, PAGE_EXECUTE_READ, etc.
    DWORD allocation_protect = 0;   // Initial protection at allocation time
    DWORD type = 0;                 // MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE

    // Helper queries
    bool is_committed() const { return state == MEM_COMMIT; }
    bool is_reserved() const { return state == MEM_RESERVE; }
    bool is_free() const { return state == MEM_FREE; }
    bool is_executable() const;
    bool is_private() const { return type == MEM_PRIVATE; }
    bool is_image() const { return type == MEM_IMAGE; }
    bool is_mapped() const { return type == MEM_MAPPED; }
    bool is_readable() const;
    bool is_writable() const;
};

// Represents a group of contiguous or non-contiguous regions sharing an AllocationBase
struct AllocationGroup
{
    uintptr_t allocation_base = 0;
    SIZE_T total_size = 0;
    std::vector<MemoryRegion> regions;

    // Helper queries
    bool is_any_executable() const;
    bool is_all_private() const;
    bool are_regions_contiguous() const;

    size_t count_committed() const;
    size_t count_reserved() const;
};

// Address Space Enumeration
bool enumerate_address_space(
    HANDLE proc,
    std::vector<MemoryRegion> &out_regions,
    std::string &out_err);

// Allocation Grouping
std::vector<AllocationGroup> group_by_allocation_base(
    const std::vector<MemoryRegion> &regions);

// Layout Filtering Options
struct LayoutFilterOptions
{
    bool executable_only = false;
    bool private_only = false;
};

// High-level process enumeration with minimum access rights & RAII
bool enumerate_process_layout(
    DWORD pid,
    std::vector<MemoryRegion> &out_regions,
    std::vector<AllocationGroup> &out_groups,
    std::string &out_process_name,
    std::string &out_err);

// Output Formatting
std::string format_layout_table(
    DWORD pid,
    const std::string &process_name,
    const std::vector<MemoryRegion> &regions,
    const std::vector<AllocationGroup> &groups,
    const LayoutFilterOptions &filters);

std::string export_layout_json(
    DWORD pid,
    const std::string &process_name,
    const std::vector<MemoryRegion> &regions,
    const std::vector<AllocationGroup> &groups,
    const LayoutFilterOptions &filters,
    bool pretty = true);

// Resolves process specification (PID or process name) and runs layout triage
int execute_cli_layout(
    const std::string &target_spec,
    const LayoutFilterOptions &filters,
    bool json_output);

} // namespace core
