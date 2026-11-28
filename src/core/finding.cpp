// src/core/finding.cpp
// Deadeye Defensive Triage Common Finding Structure & Serialization Implementation

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "core/finding.hpp"
#include "core/util.hpp"

#include <sstream>
#include <iomanip>
#include <atomic>
#include <cctype>
#include <algorithm>
#include <cstdio>

namespace core {

std::string finding_category_to_string(FindingCategory cat)
{
    switch (cat)
    {
    case FindingCategory::Observed:  return "observed";
    case FindingCategory::Indicator: return "indicator";
    case FindingCategory::Confirmed: return "confirmed";
    }
    return "observed";
}

std::string finding_severity_to_string(FindingSeverity sev)
{
    switch (sev)
    {
    case FindingSeverity::Info:   return "info";
    case FindingSeverity::Low:    return "low";
    case FindingSeverity::Medium: return "medium";
    case FindingSeverity::High:   return "high";
    }
    return "info";
}

std::string finding_confidence_to_string(FindingConfidence conf)
{
    switch (conf)
    {
    case FindingConfidence::Low:    return "low";
    case FindingConfidence::Medium: return "medium";
    case FindingConfidence::High:   return "high";
    }
    return "low";
}

FindingCategory finding_category_from_string(const std::string &s)
{
    std::string lower = s;
    for (char &c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower == "confirmed") return FindingCategory::Confirmed;
    if (lower == "indicator") return FindingCategory::Indicator;
    return FindingCategory::Observed;
}

FindingSeverity finding_severity_from_string(const std::string &s)
{
    std::string lower = s;
    for (char &c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower == "high") return FindingSeverity::High;
    if (lower == "medium" || lower == "med") return FindingSeverity::Medium;
    if (lower == "low") return FindingSeverity::Low;
    return FindingSeverity::Info;
}

FindingConfidence finding_confidence_from_string(const std::string &s)
{
    std::string lower = s;
    for (char &c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower == "high") return FindingConfidence::High;
    if (lower == "medium" || lower == "med") return FindingConfidence::Medium;
    return FindingConfidence::Low;
}

static bool is_signature_or_rule_match_check(const std::string &check)
{
    if (check.empty()) return false;
    std::string lower = check;
    for (char &c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    // Explicit prohibitions: layout, permissions, or entropy alone cannot be Confirmed
    if (lower.find("layout") != std::string::npos ||
        lower.find("permission") != std::string::npos ||
        lower.find("protect") != std::string::npos ||
        lower.find("entropy") != std::string::npos ||
        lower.find("alloc_group") != std::string::npos)
    {
        return false;
    }

    return (lower.find("pattern") != std::string::npos ||
            lower.find("signature") != std::string::npos ||
            lower.find("rule") != std::string::npos ||
            lower.find("match") != std::string::npos ||
            lower.find("integrity") != std::string::npos);
}

bool Finding::validate() const
{
    if (category == FindingCategory::Confirmed)
    {
        if (!is_signature_or_rule_match_check(check_name))
        {
            return false;
        }
    }
    return true;
}

void Finding::enforce_rules()
{
    if (category == FindingCategory::Confirmed && !is_signature_or_rule_match_check(check_name))
    {
        category = FindingCategory::Indicator;
        evidence.push_back("Rule enforced: Layout, permissions, or entropy alone cannot produce Confirmed category; downgraded to Indicator.");
    }
}

std::string generate_finding_id()
{
    static std::atomic<uint64_t> s_counter{1};
    uint64_t id = s_counter.fetch_add(1);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "FIND-%04llu", static_cast<unsigned long long>(id));
    return std::string(buf);
}

std::string format_finding_text(const Finding &f)
{
    std::ostringstream ss;
    char addr_buf[32];
    std::snprintf(addr_buf, sizeof(addr_buf), "0x%016llX", static_cast<unsigned long long>(f.region_base));
    char alloc_buf[32];
    std::snprintf(alloc_buf, sizeof(alloc_buf), "0x%016llX", static_cast<unsigned long long>(f.allocation_base));

    ss << "[" << (f.finding_id.empty() ? "FIND-0000" : f.finding_id) << "] "
       << "check: " << f.check_name << " | "
       << "category: " << finding_category_to_string(f.category) << " | "
       << "severity: " << finding_severity_to_string(f.severity) << " | "
       << "confidence: " << finding_confidence_to_string(f.confidence) << "\n";

    ss << "  Process: " << f.pid;
    if (!f.process_name.empty()) ss << " (" << f.process_name << ")";
    ss << " | Region: " << addr_buf
       << " | AllocBase: " << alloc_buf
       << " | Size: " << fmt_size_short(f.size) << "\n";

    if (!f.explanation.empty())
    {
        ss << "  Explanation: " << f.explanation << "\n";
    }

    if (!f.evidence.empty())
    {
        ss << "  Evidence:\n";
        for (const auto &ev : f.evidence)
        {
            ss << "    * " << ev << "\n";
        }
    }

    return ss.str();
}

std::string format_findings_table(const std::vector<Finding> &findings)
{
    if (findings.empty())
    {
        return "No findings recorded.\n";
    }

    std::ostringstream ss;
    ss << "===================================================================================================\n";
    ss << " Finding ID  Check Name       Category   Severity Conf   PID    Region Base        Size    Explanation\n";
    ss << "---------------------------------------------------------------------------------------------------\n";

    for (const auto &f : findings)
    {
        char reg_buf[32];
        std::snprintf(reg_buf, sizeof(reg_buf), "0x%016llX", static_cast<unsigned long long>(f.region_base));

        char row[512];
        std::string expl = f.explanation;
        if (expl.length() > 32) expl = expl.substr(0, 29) + "...";

        std::snprintf(row, sizeof(row), "%-11s %-16s %-10s %-8s %-6s %-6lu %-18s %-7s %s",
                      f.finding_id.c_str(),
                      f.check_name.substr(0, 16).c_str(),
                      finding_category_to_string(f.category).c_str(),
                      finding_severity_to_string(f.severity).c_str(),
                      finding_confidence_to_string(f.confidence).c_str(),
                      static_cast<unsigned long>(f.pid),
                      reg_buf,
                      fmt_size_short(f.size).c_str(),
                      expl.c_str());
        ss << row << "\n";
    }

    ss << "===================================================================================================\n";
    return ss.str();
}

std::string export_finding_json(const Finding &f, bool pretty)
{
    std::string nl = pretty ? "\n" : "";
    std::string ind1 = pretty ? "  " : "";
    std::string ind2 = pretty ? "    " : "";

    std::ostringstream ss;
    ss << "{" << nl;
    ss << ind1 << "\"finding_id\": \"" << escape_json(f.finding_id) << "\"," << nl;
    ss << ind1 << "\"check_name\": \"" << escape_json(f.check_name) << "\"," << nl;
    ss << ind1 << "\"pid\": " << f.pid << "," << nl;
    ss << ind1 << "\"process_name\": \"" << escape_json(f.process_name) << "\"," << nl;
    ss << ind1 << "\"region_base\": \"" << to_hex_string(f.region_base) << "\"," << nl;
    ss << ind1 << "\"allocation_base\": \"" << to_hex_string(f.allocation_base) << "\"," << nl;
    ss << ind1 << "\"size\": " << f.size << "," << nl;
    ss << ind1 << "\"category\": \"" << finding_category_to_string(f.category) << "\"," << nl;
    ss << ind1 << "\"severity\": \"" << finding_severity_to_string(f.severity) << "\"," << nl;
    ss << ind1 << "\"confidence\": \"" << finding_confidence_to_string(f.confidence) << "\"," << nl;
    ss << ind1 << "\"explanation\": \"" << escape_json(f.explanation) << "\"," << nl;

    if (f.match_address != 0)
    {
        ss << ind1 << "\"match_address\": \"" << to_hex_string(f.match_address) << "\"," << nl;
    }

    if (f.protect != 0)
    {
        ss << ind1 << "\"protect\": \"" << prot_short(f.protect) << "\"," << nl;
    }

    if (f.type != 0)
    {
        ss << ind1 << "\"type\": \"" << type_short(f.type) << "\"," << nl;
    }

    if (!f.preview_hex.empty())
    {
        ss << ind1 << "\"preview_hex\": \"" << escape_json(f.preview_hex) << "\"," << nl;
    }

    if (!f.preview_ascii.empty())
    {
        ss << ind1 << "\"preview_ascii\": \"" << escape_json(f.preview_ascii) << "\"," << nl;
    }

    ss << ind1 << "\"evidence\": [";
    for (size_t i = 0; i < f.evidence.size(); ++i)
    {
        if (i == 0) ss << nl;
        ss << ind2 << "\"" << escape_json(f.evidence[i]) << "\"" << (i + 1 < f.evidence.size() ? "," : "") << nl;
        if (i + 1 == f.evidence.size()) ss << ind1;
    }
    ss << "]" << nl;
    ss << "}";
    return ss.str();
}

std::string export_findings_json(const std::vector<Finding> &findings, bool pretty)
{
    std::string nl = pretty ? "\n" : "";
    std::string ind1 = pretty ? "  " : "";
    std::string ind2 = pretty ? "    " : "";

    std::ostringstream ss;
    ss << "{" << nl;
    ss << ind1 << "\"findings_count\": " << findings.size() << "," << nl;
    ss << ind1 << "\"findings\": [" << nl;

    for (size_t i = 0; i < findings.size(); ++i)
    {
        std::string item_json = export_finding_json(findings[i], pretty);
        // Indent item
        if (pretty)
        {
            std::istringstream lss(item_json);
            std::string line;
            while (std::getline(lss, line))
            {
                ss << ind2 << line << nl;
            }
        }
        else
        {
            ss << item_json;
        }
        if (i + 1 < findings.size())
        {
            ss << (pretty ? "," : ", ") << nl;
        }
    }

    ss << nl << ind1 << "]" << nl;
    ss << "}";
    return ss.str();
}

} // namespace core
