// src/core/triage.cpp
// Deadeye Defensive Triage Threat Engine
#include "core/triage.hpp"
#include "core/util.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>

PageEntropyProfile compute_region_entropy_profile(MemorySource &source, uintptr_t base, SIZE_T size,
                                                  DWORD type, DWORD protect,
                                                  SIZE_T full_scan_max_size,
                                                  bool force_full_scan)
{
    PageEntropyProfile prof;
    if (size == 0)
    {
        prof.ascii_profile = "n/a";
        return prof;
    }

    size_t num_pages = (size == 0) ? 0 : ((size - 1) / 4096 + 1);
    prof.total_pages = num_pages;

    // Full scan determination:
    // For private non-executable / RW regions up to full_scan_max_size (default 16 MB = 4096 pages),
    // skip sampling and scan every page to avoid averaging away localized encrypted/compressed blobs.
    bool is_non_exec = (protect == 0) || !(protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_NOACCESS));
    bool is_private_rw = (type == MEM_PRIVATE && is_non_exec);
    bool skip_sampling = force_full_scan || (is_private_rw && size <= full_scan_max_size);

    size_t pages_to_check = num_pages;
    if (!skip_sampling && pages_to_check > 64)
    {
        pages_to_check = 64;
        prof.is_sampled = true;
    }
    else
    {
        prof.is_sampled = (pages_to_check < num_pages);
    }

    std::vector<uint8_t> page_buf(4096);
    double sum_entropy = 0.0;
    size_t valid_count = 0;
    double max_ent = -1.0;

    size_t current_run = 0;
    uintptr_t current_run_start = 0;
    double current_run_sum = 0.0;

    size_t max_run = 0;
    uintptr_t best_run_start = 0;
    SIZE_T best_run_size = 0;
    double best_run_sum = 0.0;
    size_t prev_page_idx = static_cast<size_t>(-1);

    prof.ascii_profile.reserve(pages_to_check);

    for (size_t k = 0; k < pages_to_check; ++k)
    {
        size_t page_idx = (pages_to_check == num_pages) ? k : (k * (num_pages - 1) / (pages_to_check - 1));
        uintptr_t page_addr = base + page_idx * 4096;
        SIZE_T bytes_left = (page_idx * 4096 < size) ? (size - page_idx * 4096) : 0;
        SIZE_T to_read = (bytes_left < 4096) ? bytes_left : 4096;

        if (to_read < 512)
        {
            prof.ascii_profile.push_back('?');
            current_run = 0;
            current_run_sum = 0.0;
            prev_page_idx = page_idx;
            continue;
        }

        SIZE_T read_len = source.read(page_addr, to_read, page_buf.data());
        if (read_len < 512)
        {
            prof.ascii_profile.push_back('?');
            current_run = 0;
            current_run_sum = 0.0;
            prev_page_idx = page_idx;
            continue;
        }

        double h = calculate_shannon_entropy(page_buf.data(), read_len);
        sum_entropy += h;
        valid_count++;
        if (h > max_ent)
        {
            max_ent = h;
        }

        // Compact ASCII profile mapping: ._-=#
        if (h < 2.0)
            prof.ascii_profile.push_back('.');
        else if (h < 4.0)
            prof.ascii_profile.push_back('_');
        else if (h < 6.0)
            prof.ascii_profile.push_back('-');
        else if (h < 7.2)
            prof.ascii_profile.push_back('=');
        else
            prof.ascii_profile.push_back('#');

        // Contiguous high-entropy blob tracking (consecutive pages with Shannon entropy >= 7.50)
        bool is_consecutive = (k > 0 && page_idx == prev_page_idx + 1);
        if (h >= 7.50)
        {
            if (current_run > 0 && is_consecutive)
            {
                current_run++;
                current_run_sum += h;
            }
            else
            {
                current_run = 1;
                current_run_start = page_addr;
                current_run_sum = h;
            }

            if (current_run > max_run)
            {
                max_run = current_run;
                best_run_start = current_run_start;
                best_run_size = current_run * 4096;
                best_run_sum = current_run_sum;
            }
        }
        else
        {
            current_run = 0;
            current_run_sum = 0.0;
        }
        prev_page_idx = page_idx;
    }

    prof.valid_pages = valid_count;
    if (valid_count > 0)
    {
        prof.avg_entropy = sum_entropy / static_cast<double>(valid_count);
        prof.max_entropy = max_ent;
    }
    else
    {
        prof.avg_entropy = -1.0;
        prof.max_entropy = -1.0;
        prof.ascii_profile = "n/a";
    }

    prof.max_consecutive_high_entropy_pages = max_run;
    prof.high_entropy_blob_addr = best_run_start;
    prof.high_entropy_blob_size = best_run_size;
    prof.high_entropy_blob_avg = (max_run > 0) ? (best_run_sum / static_cast<double>(max_run)) : 0.0;

    return prof;
}

TriageReport run_source_triage(std::shared_ptr<MemorySource> source,
                               std::vector<RegionInfo> &regions,
                               std::atomic<bool> *abort_flag,
                               void (*progress_cb)(SIZE_T current, SIZE_T total, void *user_data),
                               void *user_data)
{
    TriageReport report;
    if (!source)
        return report;

    report.source_description = source->describe();
    report.source_kind = source->kind();
    report.source_base = source->get_base_address();
    MemorySourceCapabilities caps = source->capabilities();
    report.protection_is_synthetic = caps.protection_is_synthetic;
    report.pid = (caps.is_live) ? source->get_pid() : 0;

    SIZE_T total_regions = regions.size();

    if (caps.is_live)
    {
        // Dynamic live process heuristics
        report.rules_not_evaluated = {
            "STATIC_WX_SECTION",
            "STATIC_EP_OUTSIDE_EXEC",
            "STATIC_NONTRIVIAL_OVERLAY"
        };

        std::vector<LoadedModuleRange> peb_modules;
        bool peb_ok = source->query_peb_modules(peb_modules, report.wow64_unsupported);

        std::vector<uint8_t> header_buf(4096);

        for (size_t i = 0; i < regions.size(); ++i)
        {
            if (abort_flag != nullptr && abort_flag->load(std::memory_order_relaxed))
                break;

            RegionInfo &reg = regions[i];

            // 1. Calculate Shannon entropy profile (page-wise & region aggregation)
            PageEntropyProfile ent_prof = compute_region_entropy_profile(*source, reg.base, reg.size, reg.type, reg.protect);
            reg.avg_entropy = ent_prof.avg_entropy;
            reg.max_entropy = ent_prof.max_entropy;
            reg.entropy_ascii_profile = ent_prof.ascii_profile;
            reg.entropy_sampled = ent_prof.is_sampled;
            reg.entropy = (ent_prof.avg_entropy > 0.0) ? ent_prof.avg_entropy : 0.0;
            reg.max_consecutive_high_entropy_pages = ent_prof.max_consecutive_high_entropy_pages;
            reg.high_entropy_blob_addr = ent_prof.high_entropy_blob_addr;
            reg.high_entropy_blob_size = ent_prof.high_entropy_blob_size;

            RegionEntropyJson rej;
            rej.base = reg.base;
            rej.avg_entropy = ent_prof.avg_entropy;
            rej.max_entropy = ent_prof.max_entropy;
            rej.ascii_profile = ent_prof.ascii_profile;
            rej.max_consecutive_high_entropy_pages = ent_prof.max_consecutive_high_entropy_pages;
            rej.high_entropy_blob_addr = ent_prof.high_entropy_blob_addr;
            rej.high_entropy_blob_size = ent_prof.high_entropy_blob_size;
            report.entropy_profiles.push_back(rej);

            // Check for injected PE header in MEM_PRIVATE regions
            if (reg.type == MEM_PRIVATE)
            {
                SIZE_T to_read = (reg.size < 4096) ? reg.size : 4096;
                SIZE_T bytes_read = source->read(reg.base, to_read, header_buf.data());
                if (bytes_read > 0 && has_pe_header(header_buf.data(), bytes_read))
                {
                    reg.is_pe_in_private = true;
                }
            }

            // Check for unlinked MEM_IMAGE allocations (missing from PEB loader list)
            if (!report.wow64_unsupported && peb_ok && reg.type == MEM_IMAGE && reg.base == reg.alloc_base)
            {
                bool in_peb = false;
                for (const auto &mod : peb_modules)
                {
                    if (mod.base == reg.base)
                    {
                        in_peb = true;
                        break;
                    }
                }
                if (!in_peb)
                {
                    reg.is_unlinked_image = true;
                }
            }

            // Calculate additive triage severity score and confidence
            TriageFinding finding;
            finding.region_index = i;
            finding.base = reg.base;
            finding.size = reg.size;
            finding.alloc_base = reg.alloc_base;
            finding.type = reg.type;
            finding.protect = reg.protect;
            finding.alloc_protect = reg.alloc_protect;
            finding.severity_score = 0;
            finding.confidence_score = 0;

            bool is_exec = (reg.protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

            if (reg.is_pe_in_private)
            {
                finding.severity_score += WEIGHT_INJECTED_PE;
                finding.flags.push_back("INJECTED_PE");
                finding.reasons.push_back("Injected PE/Reflective DLL header in private memory (+" +
                                          std::to_string(WEIGHT_INJECTED_PE) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "INJECTED_PE";
                ev.observation_type = EvidenceObservationType::DirectObservation;
                ev.severity_points = WEIGHT_INJECTED_PE;
                ev.confidence_points = 90;
                ev.description = "Direct byte match: MZ / PE header signatures identified inside private memory allocation";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 90);
            }
            if (reg.is_unlinked_image)
            {
                finding.severity_score += WEIGHT_UNLINKED_MODULE;
                finding.flags.push_back("UNLINKED_MODULE");
                finding.reasons.push_back("Image allocation unlinked from PEB loader list (+" +
                                          std::to_string(WEIGHT_UNLINKED_MODULE) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "UNLINKED_MODULE";
                ev.observation_type = EvidenceObservationType::DirectObservation;
                ev.severity_points = WEIGHT_UNLINKED_MODULE;
                ev.confidence_points = 80;
                ev.description = "Direct kernel query: MEM_IMAGE base not present in PEB InLoadOrderModuleList";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 80);
            }
            if (reg.private_rwx)
            {
                finding.severity_score += WEIGHT_PRIVATE_RWX;
                finding.flags.push_back("PRIVATE_RWX");
                finding.reasons.push_back("Private memory with RWX/RXC protection (+" +
                                          std::to_string(WEIGHT_PRIVATE_RWX) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "PRIVATE_RWX";
                ev.observation_type = EvidenceObservationType::Heuristic;
                ev.severity_points = WEIGHT_PRIVATE_RWX;
                ev.confidence_points = 50;
                ev.description = "Heuristic: Private allocation holds simultaneous writable and executable rights";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 50);
            }
            if (reg.write_then_flip)
            {
                finding.severity_score += WEIGHT_WRITE_THEN_FLIP;
                finding.flags.push_back("WRITE_THEN_FLIP");
                finding.reasons.push_back("Write-then-flip: allocated writable, currently executable (+" +
                                          std::to_string(WEIGHT_WRITE_THEN_FLIP) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "WRITE_THEN_FLIP";
                ev.observation_type = EvidenceObservationType::Heuristic;
                ev.severity_points = WEIGHT_WRITE_THEN_FLIP;
                ev.confidence_points = 55;
                ev.description = "Heuristic: AllocationProtect indicates memory was prepared writable and subsequently flipped to executable";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 55);
            }
            if (reg.is_unbacked_exec)
            {
                finding.severity_score += WEIGHT_UNBACKED_EXEC;
                finding.flags.push_back("UNBACKED_EXEC");
                finding.reasons.push_back("Executable memory not backed by a disk image (+" +
                                          std::to_string(WEIGHT_UNBACKED_EXEC) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "UNBACKED_EXEC";
                ev.observation_type = (reg.private_rwx || reg.write_then_flip) ?
                                      EvidenceObservationType::CorrelatedContext :
                                      EvidenceObservationType::Heuristic;
                ev.severity_points = WEIGHT_UNBACKED_EXEC;
                ev.confidence_points = 35;
                ev.description = (reg.private_rwx || reg.write_then_flip) ?
                                 "Correlated context: Unbacked executable property co-occurs with private memory flags" :
                                 "Heuristic: Execution capability present without backing image file";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 35);
            }
            if (reg.behavior_unpack_detected)
            {
                finding.severity_score += WEIGHT_BEHAVIOR_UNPACK;
                finding.flags.push_back("BEHAVIOR_UNPACK");
                finding.reasons.push_back("Unpack detected: memory flipped to executable with byte changes / entropy shift (+" +
                                          std::to_string(WEIGHT_BEHAVIOR_UNPACK) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "BEHAVIOR_UNPACK";
                ev.observation_type = EvidenceObservationType::DirectObservation;
                ev.severity_points = WEIGHT_BEHAVIOR_UNPACK;
                ev.confidence_points = 90;
                ev.description = "Direct observation: Time-series transition from non-executable to executable with simultaneous payload alteration";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 90);
            }
            if (reg.sleep_obfuscation_detected)
            {
                finding.severity_score += WEIGHT_SLEEP_OBFUSCATION;
                finding.flags.push_back("SLEEP_OBFUSCATION");
                finding.reasons.push_back("Sleep obfuscation detected: oscillating between dormant encrypted and active executable (+" +
                                          std::to_string(WEIGHT_SLEEP_OBFUSCATION) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "SLEEP_OBFUSCATION";
                ev.observation_type = EvidenceObservationType::DirectObservation;
                ev.severity_points = WEIGHT_SLEEP_OBFUSCATION;
                ev.confidence_points = 95;
                ev.description = "Direct observation: Periodic oscillation between dormant encrypted/inaccessible state and active executable state";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 95);
            }

            // Static Triage Rule: HIGH_ENTROPY_EXEC (executable region/page with entropy >= 7.2)
            if (is_exec && (ent_prof.max_entropy >= 7.2 || ent_prof.avg_entropy >= 7.2))
            {
                finding.severity_score += WEIGHT_HIGH_ENTROPY_EXEC;
                finding.flags.push_back("HIGH_ENTROPY_EXEC");
                char ent_buf[64];
                std::snprintf(ent_buf, sizeof(ent_buf), "avg %.2f, max %.2f", ent_prof.avg_entropy, ent_prof.max_entropy);
                finding.reasons.push_back(std::string("Executable region with high Shannon entropy (") + ent_buf +
                                          " >= 7.20, possible packed/encrypted code) (+" +
                                          std::to_string(WEIGHT_HIGH_ENTROPY_EXEC) + ")");
                TriageEvidenceItem ev;
                ev.rule_name = "HIGH_ENTROPY_EXEC";
                ev.observation_type = EvidenceObservationType::Heuristic;
                ev.severity_points = WEIGHT_HIGH_ENTROPY_EXEC;
                ev.confidence_points = 65;
                ev.description = "Statistical heuristic: Shannon entropy in executable range exceeds 7.20 (entropy is a hint, not proof of malice)";
                finding.evidence_items.push_back(ev);
                finding.confidence_score = (std::max)(finding.confidence_score, 65);
            }

            // Static Triage Rule: HIGH_ENTROPY_PRIVATE
            // Triggers on:
            // 1) Whole region >= 16KB with avg entropy >= 7.40, OR
            // 2) Contiguous blob: >= 4 consecutive pages (>= 16KB) with entropy >= 7.50
            bool whole_region_high_ent = (reg.type == MEM_PRIVATE && !is_exec && reg.size >= 16384 && ent_prof.avg_entropy >= 7.4);
            bool contiguous_blob_high_ent = (reg.type == MEM_PRIVATE && !is_exec && ent_prof.max_consecutive_high_entropy_pages >= 4);

            if (whole_region_high_ent || contiguous_blob_high_ent)
            {
                finding.severity_score += WEIGHT_HIGH_ENTROPY_PRIVATE;
                finding.flags.push_back("HIGH_ENTROPY_PRIVATE");

                if (whole_region_high_ent)
                {
                    char ent_buf[32];
                    std::snprintf(ent_buf, sizeof(ent_buf), "avg %.2f", ent_prof.avg_entropy);
                    finding.reasons.push_back(std::string("Private non-executable buffer >= 16KB with high Shannon entropy (") +
                                              ent_buf + " >= 7.40, possible encrypted payload or blob) (+" +
                                              std::to_string(WEIGHT_HIGH_ENTROPY_PRIVATE) + ")");
                    TriageEvidenceItem ev;
                    ev.rule_name = "HIGH_ENTROPY_PRIVATE";
                    ev.observation_type = EvidenceObservationType::Heuristic;
                    ev.severity_points = WEIGHT_HIGH_ENTROPY_PRIVATE;
                    ev.confidence_points = 50;
                    ev.description = "Statistical heuristic: Dense non-executable private data buffer exhibiting high entropy";
                    finding.evidence_items.push_back(ev);
                    finding.confidence_score = (std::max)(finding.confidence_score, 50);
                }
                else
                {
                    char ent_buf[64];
                    std::snprintf(ent_buf, sizeof(ent_buf), "avg %.2f", ent_prof.high_entropy_blob_avg);
                    finding.reasons.push_back("Private non-executable buffer contains contiguous high-entropy blob (" +
                                              std::to_string(ent_prof.max_consecutive_high_entropy_pages) + " pages, ~" +
                                              std::to_string(ent_prof.high_entropy_blob_size / 1024) + " KB at 0x" +
                                              to_hex_string(ent_prof.high_entropy_blob_addr) + " with " + ent_buf +
                                              " >= 7.50, possible embedded encrypted payload) (+" +
                                              std::to_string(WEIGHT_HIGH_ENTROPY_PRIVATE) + ")");
                    TriageEvidenceItem ev;
                    ev.rule_name = "HIGH_ENTROPY_PRIVATE";
                    ev.observation_type = EvidenceObservationType::Heuristic;
                    ev.severity_points = WEIGHT_HIGH_ENTROPY_PRIVATE;
                    ev.confidence_points = 60;
                    ev.description = "Statistical heuristic: Contiguous run of " +
                                     std::to_string(ent_prof.max_consecutive_high_entropy_pages) +
                                     " high-entropy pages (>= 7.50) detected within private non-executable region";
                    finding.evidence_items.push_back(ev);
                    finding.confidence_score = (std::max)(finding.confidence_score, 60);
                }
            }

            // Identify benign runtime JIT profile:
            // Unbacked executable without injected PE headers, unlinked images, or behavior shifts
            if (reg.is_unbacked_exec && !reg.is_pe_in_private && !reg.is_unlinked_image &&
                !reg.behavior_unpack_detected && !reg.sleep_obfuscation_detected &&
                ent_prof.max_entropy < 7.2)
            {
                finding.is_likely_jit = true;
                // If only unbacked executable / private RWX is present without malicious signatures,
                // note benign runtime JIT context and cap confidence
                if (finding.confidence_score > CONF_MIN_MEDIUM)
                {
                    finding.confidence_score = CONF_MIN_MEDIUM;
                }
                finding.reasons.push_back("Contextual note: Allocation exhibits pattern typical of runtime JIT engines (.NET/CLR, JVM, V8); confidence adjusted");
            }

            // Severity Labeling
            if (finding.severity_score >= SEV_MIN_CRITICAL) finding.severity_label = "CRIT";
            else if (finding.severity_score >= SEV_MIN_HIGH) finding.severity_label = "HIGH";
            else if (finding.severity_score >= SEV_MIN_MEDIUM) finding.severity_label = "MED";
            else if (finding.severity_score >= SEV_MIN_LOW) finding.severity_label = "LOW";
            else
            {
                finding.severity_label = "CLEAN";
                finding.reasons.push_back("No suspicious indicators detected (absence of findings does not guarantee process is clean).");
            }

            // Confidence Labeling
            if (finding.confidence_score >= CONF_MIN_CONFIRMED) finding.confidence_label = "CONFIRMED";
            else if (finding.confidence_score >= CONF_MIN_HIGH) finding.confidence_label = "HIGH";
            else if (finding.confidence_score >= CONF_MIN_MEDIUM) finding.confidence_label = "MED";
            else if (finding.confidence_score >= CONF_MIN_LOW) finding.confidence_label = "LOW";
            else finding.confidence_label = "INFORMATIONAL";

            report.findings.push_back(finding);

            if (progress_cb != nullptr && (i % 20 == 0 || i + 1 == total_regions))
            {
                progress_cb(i + 1, total_regions, user_data);
            }
        }
    }
    else if (source->kind() == MemorySourceKind::MappedPe)
    {
        // Mapped PE static heuristics
        report.rules_not_evaluated = {
            "INJECTED_PE",
            "UNLINKED_MODULE",
            "PRIVATE_RWX",
            "WRITE_THEN_FLIP",
            "UNBACKED_EXEC",
            "BEHAVIOR_UNPACK",
            "SLEEP_OBFUSCATION",
            "SLEEP_MASK_SUSPECT (requires live process)",
            "KEY_ROTATION_SUSPECT (requires live process)",
            "DECRYPT_ON_WAKE (requires live process)",
            "BEHAVIOR_TRACKER (requires live process)"
        };

        PeSummaryInfo pe_info;
        bool has_pe = source->get_pe_summary(pe_info);

        for (size_t i = 0; i < regions.size(); ++i)
        {
            if (abort_flag != nullptr && abort_flag->load(std::memory_order_relaxed))
                break;

            RegionInfo &reg = regions[i];

            // 1. Calculate Shannon entropy profile (page-wise & region aggregation)
            PageEntropyProfile ent_prof = compute_region_entropy_profile(*source, reg.base, reg.size, reg.type, reg.protect);
            reg.avg_entropy = ent_prof.avg_entropy;
            reg.max_entropy = ent_prof.max_entropy;
            reg.entropy_ascii_profile = ent_prof.ascii_profile;
            reg.entropy_sampled = ent_prof.is_sampled;
            reg.entropy = (ent_prof.avg_entropy > 0.0) ? ent_prof.avg_entropy : 0.0;
            reg.max_consecutive_high_entropy_pages = ent_prof.max_consecutive_high_entropy_pages;
            reg.high_entropy_blob_addr = ent_prof.high_entropy_blob_addr;
            reg.high_entropy_blob_size = ent_prof.high_entropy_blob_size;

            RegionEntropyJson rej;
            rej.base = reg.base;
            rej.avg_entropy = ent_prof.avg_entropy;
            rej.max_entropy = ent_prof.max_entropy;
            rej.ascii_profile = ent_prof.ascii_profile;
            rej.max_consecutive_high_entropy_pages = ent_prof.max_consecutive_high_entropy_pages;
            rej.high_entropy_blob_addr = ent_prof.high_entropy_blob_addr;
            rej.high_entropy_blob_size = ent_prof.high_entropy_blob_size;
            report.entropy_profiles.push_back(rej);

            TriageFinding finding;
            finding.region_index = i;
            finding.base = reg.base;
            finding.size = reg.size;
            finding.alloc_base = reg.alloc_base;
            finding.type = reg.type;
            finding.protect = reg.protect;
            finding.alloc_protect = reg.alloc_protect;
            finding.severity_score = 0;

            // 1. Static Heuristic: W+X section
            bool is_exec = (reg.protect == PAGE_EXECUTE || reg.protect == PAGE_EXECUTE_READ ||
                            reg.protect == PAGE_EXECUTE_READWRITE || reg.protect == PAGE_EXECUTE_WRITECOPY);
            bool is_write = (reg.protect == PAGE_READWRITE || reg.protect == PAGE_WRITECOPY ||
                             reg.protect == PAGE_EXECUTE_READWRITE || reg.protect == PAGE_EXECUTE_WRITECOPY);

            if (is_exec && is_write)
            {
                finding.severity_score += WEIGHT_STATIC_WX_SECTION;
                finding.flags.push_back("STATIC_WX_SECTION");
                finding.reasons.push_back("Static: Section has both Writable and Executable rights (W+X) (+" +
                                          std::to_string(WEIGHT_STATIC_WX_SECTION) + ")");
            }

            // 2. Static Heuristic: Entry point outside executable sections
            if (has_pe && pe_info.ep_outside_exec_sections)
            {
                uintptr_t ep_va = pe_info.effective_base + pe_info.entry_point_rva;
                if (ep_va >= reg.base && ep_va < reg.base + reg.size)
                {
                    finding.severity_score += WEIGHT_STATIC_EP_OUTSIDE_EXEC;
                    finding.flags.push_back("STATIC_EP_OUTSIDE_EXEC");
                    finding.reasons.push_back("Static: Entry point is outside all executable sections (+" +
                                              std::to_string(WEIGHT_STATIC_EP_OUTSIDE_EXEC) + ")");
                }
            }

            // 3. Static Heuristic: Section with executable rights and high Shannon entropy (>=7.2)
            double ent = (ent_prof.max_entropy >= 7.2) ? ent_prof.max_entropy : ((reg.entropy > 0.0) ? reg.entropy : reg.last_entropy);
            if (is_exec && ent >= 7.2)
            {
                finding.severity_score += WEIGHT_STATIC_EXEC_HIGH_ENTROPY;
                finding.flags.push_back("STATIC_EXEC_HIGH_ENTROPY");
                char ent_buf[32];
                std::snprintf(ent_buf, sizeof(ent_buf), "%.2f", ent);
                finding.reasons.push_back(std::string("Static: Executable section with high entropy (") + ent_buf +
                                          " >= 7.20, possible packed/encrypted payload) (+" +
                                          std::to_string(WEIGHT_STATIC_EXEC_HIGH_ENTROPY) + ")");
            }

            // 4. Static Heuristic: Non-trivial overlay (> 512 bytes) (assigned to final section)
            if (has_pe && pe_info.overlay_size > 512 && (i + 1 == regions.size()))
            {
                finding.severity_score += WEIGHT_STATIC_NONTRIVIAL_OVERLAY;
                finding.flags.push_back("STATIC_NONTRIVIAL_OVERLAY");
                finding.reasons.push_back("Static: Non-trivial overlay detected after raw sections (" +
                                          std::to_string(pe_info.overlay_size) + " bytes) (+" +
                                          std::to_string(WEIGHT_STATIC_NONTRIVIAL_OVERLAY) + ")");
            }

            // Severity & Confidence Labeling
            if (finding.severity_score >= SEV_MIN_CRITICAL) finding.severity_label = "CRIT";
            else if (finding.severity_score >= SEV_MIN_HIGH) finding.severity_label = "HIGH";
            else if (finding.severity_score >= SEV_MIN_MEDIUM) finding.severity_label = "MED";
            else if (finding.severity_score >= SEV_MIN_LOW) finding.severity_label = "LOW";
            else
            {
                finding.severity_label = "CLEAN";
                finding.reasons.push_back("No suspicious static indicators detected in section.");
            }

            finding.confidence_score = (std::min)(100, finding.severity_score);
            if (finding.confidence_score >= CONF_MIN_CONFIRMED) finding.confidence_label = "CONFIRMED";
            else if (finding.confidence_score >= CONF_MIN_HIGH) finding.confidence_label = "HIGH";
            else if (finding.confidence_score >= CONF_MIN_MEDIUM) finding.confidence_label = "MED";
            else if (finding.confidence_score >= CONF_MIN_LOW) finding.confidence_label = "LOW";
            else finding.confidence_label = "INFORMATIONAL";

            report.findings.push_back(finding);

            if (progress_cb != nullptr && (i % 20 == 0 || i + 1 == total_regions))
            {
                progress_cb(i + 1, total_regions, user_data);
            }
        }
    }
    else // RawFileSource
    {
        report.rules_not_evaluated = {
            "INJECTED_PE",
            "UNLINKED_MODULE",
            "PRIVATE_RWX",
            "WRITE_THEN_FLIP",
            "UNBACKED_EXEC",
            "BEHAVIOR_UNPACK",
            "SLEEP_OBFUSCATION",
            "STATIC_WX_SECTION",
            "STATIC_EP_OUTSIDE_EXEC",
            "STATIC_EXEC_HIGH_ENTROPY",
            "STATIC_NONTRIVIAL_OVERLAY",
            "SLEEP_MASK_SUSPECT (requires live process)",
            "KEY_ROTATION_SUSPECT (requires live process)",
            "DECRYPT_ON_WAKE (requires live process)",
            "BEHAVIOR_TRACKER (requires live process)"
        };

        for (size_t i = 0; i < regions.size(); ++i)
        {
            RegionInfo &reg = regions[i];

            // Calculate Shannon entropy profile
            PageEntropyProfile ent_prof = compute_region_entropy_profile(*source, reg.base, reg.size, reg.type, reg.protect);
            reg.avg_entropy = ent_prof.avg_entropy;
            reg.max_entropy = ent_prof.max_entropy;
            reg.entropy_ascii_profile = ent_prof.ascii_profile;
            reg.entropy_sampled = ent_prof.is_sampled;
            reg.entropy = (ent_prof.avg_entropy > 0.0) ? ent_prof.avg_entropy : 0.0;
            reg.max_consecutive_high_entropy_pages = ent_prof.max_consecutive_high_entropy_pages;
            reg.high_entropy_blob_addr = ent_prof.high_entropy_blob_addr;
            reg.high_entropy_blob_size = ent_prof.high_entropy_blob_size;

            RegionEntropyJson rej;
            rej.base = reg.base;
            rej.avg_entropy = ent_prof.avg_entropy;
            rej.max_entropy = ent_prof.max_entropy;
            rej.ascii_profile = ent_prof.ascii_profile;
            rej.max_consecutive_high_entropy_pages = ent_prof.max_consecutive_high_entropy_pages;
            rej.high_entropy_blob_addr = ent_prof.high_entropy_blob_addr;
            rej.high_entropy_blob_size = ent_prof.high_entropy_blob_size;
            report.entropy_profiles.push_back(rej);

            TriageFinding finding;
            finding.region_index = i;
            finding.base = reg.base;
            finding.size = reg.size;
            finding.alloc_base = reg.alloc_base;
            finding.type = reg.type;
            finding.protect = reg.protect;
            finding.alloc_protect = reg.alloc_protect;
            finding.severity_score = 0;
            finding.confidence_score = 0;
            finding.severity_label = "CLEAN";
            finding.confidence_label = "INFORMATIONAL";
            finding.reasons.push_back("Raw file dump: dynamic execution rules unevaluated; no findings does not prove file is clean.");
            report.findings.push_back(finding);
        }
    }

    // Sort findings by severity score descending (highest threat first)
    std::stable_sort(report.findings.begin(), report.findings.end(),
                     [](const TriageFinding &a, const TriageFinding &b)
                     {
                         return a.severity_score > b.severity_score;
                     });

    return report;
}
