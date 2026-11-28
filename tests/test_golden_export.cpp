// tests/test_golden_export.cpp
// Dedicated test tool for exporting triage report JSON from a target process PID.
// Used exclusively by automated testing scripts (tests/verify_golden.ps1).
// Deadeye itself is purely a Windows GUI application with zero command line options.

#include <windows.h>
#include <cstdio>
#include <memory>
#include <vector>
#include <string>

#include "core/util.hpp"
#include "core/memsource.hpp"
#include "core/live_source.hpp"
#include "core/triage.hpp"
#include "core/json_export.hpp"

int main(int argc, char *argv[])
{
    if (argc < 3)
    {
        std::fprintf(stderr, "Usage: test_golden_export <PID> <output_json>\n");
        return 1;
    }

    enable_debug_privilege();

    DWORD target_pid = 0;
    if (!parse_pid_string(argv[1], target_pid) || target_pid == 0)
    {
        std::fprintf(stderr, "Invalid PID: %s\n", argv[1]);
        return 1;
    }

    std::string out_file = argv[2];
    auto live_src = std::make_shared<LiveProcessSource>(target_pid);
    if (live_src->get_raw_handle() == nullptr)
    {
        std::fprintf(stderr, "Failed to open process PID %lu\n", target_pid);
        return 1;
    }

    std::vector<RegionInfo> regions;
    std::string err;
    if (!live_src->query_regions(regions, err))
    {
        std::fprintf(stderr, "Failed to query regions: %s\n", err.c_str());
        return 1;
    }

    TriageReport report = run_source_triage(live_src, regions);
    std::string json_data = export_triage_json(report);

    FILE *fp = std::fopen(out_file.c_str(), "wb");
    if (!fp)
    {
        std::fprintf(stderr, "Failed to open output file: %s\n", out_file.c_str());
        return 1;
    }

    std::fwrite(json_data.data(), 1, json_data.size(), fp);
    std::fclose(fp);
    return 0;
}
