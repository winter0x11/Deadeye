// src/gui/forensics_dialog.cpp
// Deadeye Binary Modification Forensics & Patch Pattern Analysis Dialog Implementation

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "gui/forensics_dialog.hpp"
#include "gui/app.hpp"
#include "gui/controls.hpp"
#include "gui/views.hpp"
#include "core/forensics.hpp"
#include "core/util.hpp"

#include <commctrl.h>
#include <commdlg.h>
#include <cstdio>
#include <string>
#include <vector>
#include <atomic>
#include <thread>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>

namespace gui {

#define ID_FREN_COMBO_MODE       8201
#define ID_FREN_EDIT_PATH        8202
#define ID_FREN_BTN_BROWSE       8203
#define ID_FREN_BTN_ANALYZE      8204
#define ID_FREN_BTN_CANCEL       8205
#define ID_FREN_COMBO_CAT_FILTER 8206
#define ID_FREN_COMBO_SEV_FILTER 8207
#define ID_FREN_COMBO_CONF_FILTER 8208
#define ID_FREN_EDIT_SEARCH      8209
#define ID_FREN_LIST_FINDINGS    8210
#define ID_FREN_EDIT_EXPLANATION 8211
#define ID_FREN_EDIT_DISASM      8212
#define ID_FREN_BTN_GOTO         8213
#define ID_FREN_BTN_EXPORT_JSON  8214
#define ID_FREN_BTN_ADD_TIMELINE 8215
#define ID_FREN_BTN_CLOSE        8216

#define WM_FORENSICS_PROGRESS    (WM_USER + 30)
#define WM_FORENSICS_COMPLETE    (WM_USER + 31)

struct ForensicsDialogData
{
    HWND hComboMode = nullptr;
    HWND hEditPath = nullptr;
    HWND hBtnBrowse = nullptr;
    HWND hBtnAnalyze = nullptr;
    HWND hBtnCancel = nullptr;
    HWND hLblOverview = nullptr;
    HWND hComboCatFilter = nullptr;
    HWND hComboSevFilter = nullptr;
    HWND hComboConfFilter = nullptr;
    HWND hEditSearch = nullptr;
    HWND hListFindings = nullptr;
    HWND hEditExplanation = nullptr;
    HWND hEditDisasm = nullptr;
    HWND hLblStatus = nullptr;
    HWND hBtnGoto = nullptr;
    HWND hBtnExportJson = nullptr;
    HWND hBtnAddTimeline = nullptr;
    HWND hBtnClose = nullptr;

    core::ForensicsReport report;
    std::vector<size_t> filtered_indices;

    std::atomic<bool> is_analyzing{false};
    std::atomic<bool> abort_flag{false};
    HANDLE hWorkerThread = nullptr;

    float progress_pct = 0.0f;
    std::string progress_status;
    bool scan_success = false;
    std::string scan_error;
};

struct ForensicsThreadParams
{
    HWND hwnd = nullptr;
    ForensicsDialogData *data = nullptr;
    std::string path;
    bool is_live = false;
    DWORD pid = 0;
    uintptr_t live_base = 0;
};

static void update_findings_filter(ForensicsDialogData *data);
static void populate_findings_list(ForensicsDialogData *data);
static void show_finding_details(ForensicsDialogData *data, int sel_item);
static void navigate_to_selected_finding(ForensicsDialogData *data);

// ============================================================================
// Background Worker Thread
// ============================================================================

static DWORD WINAPI ForensicsWorkerProc(LPVOID lpParam)
{
    auto *params = reinterpret_cast<ForensicsThreadParams*>(lpParam);
    if (!params || !params->data) return 1;

    HWND hwnd = params->hwnd;
    ForensicsDialogData *data = params->data;

    auto progress_cb = [hwnd, data](float pct, const std::string &status) {
        data->progress_pct = pct;
        data->progress_status = status;
        PostMessageA(hwnd, WM_FORENSICS_PROGRESS, 0, 0);
    };

    core::ForensicsAnalysisOptions opts;
    core::ForensicsReport rpt;
    bool ok = false;

    if (params->is_live && params->pid != 0)
    {
        ok = core::analyze_binary_forensics_process(
            params->pid,
            params->path,
            params->live_base,
            rpt,
            opts,
            progress_cb,
            &data->abort_flag
        );
    }
    else
    {
        std::vector<uint8_t> file_bytes;
        if (core::read_binary_file(params->path, file_bytes))
        {
            ok = core::analyze_binary_forensics_file(
                params->path,
                file_bytes,
                rpt,
                opts,
                progress_cb,
                &data->abort_flag
            );
        }
        else
        {
            rpt.error_message = "Failed to read binary file: " + params->path;
            rpt.is_incomplete = true;
        }
    }

    data->report = std::move(rpt);
    data->scan_success = ok;
    data->scan_error = data->report.error_message;

    PostMessageA(hwnd, WM_FORENSICS_COMPLETE, 0, 0);
    delete params;
    return 0;
}

// ============================================================================
// UI Event Handlers & Filtering
// ============================================================================

static void start_analysis(HWND hwnd, ForensicsDialogData *data)
{
    if (data->is_analyzing.load()) return;

    char path_buf[MAX_PATH] = {};
    GetWindowTextA(data->hEditPath, path_buf, sizeof(path_buf));
    std::string path = path_buf;
    if (path.empty())
    {
        MessageBoxA(hwnd, "Please specify a valid executable file or target process path.", "Forensics Analysis", MB_OK | MB_ICONWARNING);
        return;
    }

    int mode = static_cast<int>(SendMessageA(data->hComboMode, CB_GETCURSEL, 0, 0));
    bool is_live = (mode == 1);
    DWORD pid = 0;
    uintptr_t live_base = 0;

    if (is_live)
    {
        pid = get_app_state().current_pid;
        if (pid == 0)
        {
            MessageBoxA(hwnd, "No live target process attached. Please attach to a process first or select 'Analyze Static Binary File'.",
                        "Forensics Analysis", MB_OK | MB_ICONWARNING);
            return;
        }
        live_base = get_app_state().current_source ? get_app_state().current_source->get_base_address() : 0;
    }

    data->is_analyzing.store(true);
    data->abort_flag.store(false);

    EnableWindow(data->hBtnAnalyze, FALSE);
    EnableWindow(data->hBtnCancel, TRUE);
    EnableWindow(data->hBtnBrowse, FALSE);
    EnableWindow(data->hComboMode, FALSE);

    SetWindowTextA(data->hLblStatus, "Analysis in progress... Please wait.");

    auto *params = new ForensicsThreadParams();
    params->hwnd = hwnd;
    params->data = data;
    params->path = path;
    params->is_live = is_live;
    params->pid = pid;
    params->live_base = live_base;

    data->hWorkerThread = CreateThread(nullptr, 0, ForensicsWorkerProc, params, 0, nullptr);
}

static void cancel_analysis(ForensicsDialogData *data)
{
    if (data->is_analyzing.load())
    {
        data->abort_flag.store(true);
        SetWindowTextA(data->hLblStatus, "Aborting analysis...");
    }
}

static void update_overview_label(ForensicsDialogData *data)
{
    const auto &r = data->report;
    char buf[512];
    std::snprintf(buf, sizeof(buf),
        "Target: %s  |  Arch: %s  |  Size: %llu bytes  |  EP: 0x%X  |  Overlay: %llu bytes\n"
        "Timestamp: %s  |  Checksum: 0x%X (Calc: 0x%X, %s)\n"
        "Findings: %zu Total  |  %zu CRIT  |  %zu HIGH  |  %zu MED  |  %zu LOW  |  %zu Confirmed",
        r.target_name.empty() ? "<none>" : r.target_name.c_str(),
        r.architecture.empty() ? "N/A" : r.architecture.c_str(),
        static_cast<unsigned long long>(r.file_size),
        r.entry_point_rva,
        static_cast<unsigned long long>(r.overlay_size),
        r.timestamp_str.empty() ? "N/A" : r.timestamp_str.c_str(),
        r.pe_checksum,
        r.calculated_checksum,
        (r.pe_checksum == 0 ? "Not checked (0)" : (r.checksum_matched ? "MATCHED" : "MISMATCH")),
        r.findings.size(),
        r.count_critical,
        r.count_high,
        r.count_medium,
        r.count_low,
        r.count_confirmed
    );
    SetWindowTextA(data->hLblOverview, buf);
}

static void update_findings_filter(ForensicsDialogData *data)
{
    data->filtered_indices.clear();

    int cat_filter = static_cast<int>(SendMessageA(data->hComboCatFilter, CB_GETCURSEL, 0, 0));
    int sev_filter = static_cast<int>(SendMessageA(data->hComboSevFilter, CB_GETCURSEL, 0, 0));
    int conf_filter = static_cast<int>(SendMessageA(data->hComboConfFilter, CB_GETCURSEL, 0, 0));

    char search_buf[128] = {};
    GetWindowTextA(data->hEditSearch, search_buf, sizeof(search_buf));
    std::string search_str = search_buf;
    for (char &c : search_str) c = static_cast<char>(std::tolower(c));

    for (size_t i = 0; i < data->report.findings.size(); ++i)
    {
        const auto &f = data->report.findings[i];

        // Category filter (0 = All)
        if (cat_filter > 0)
        {
            if (static_cast<int>(f.category) + 1 != cat_filter) continue;
        }

        // Severity filter (0 = All, 1 = CRIT, 2 = HIGH, 3 = MED, 4 = LOW, 5 = INFO)
        if (sev_filter > 0)
        {
            if (static_cast<int>(f.severity) + 1 != sev_filter) continue;
        }

        // Confidence filter (0 = All, 1 = Confirmed, 2 = High, 3 = Medium, 4 = Low)
        if (conf_filter > 0)
        {
            if (static_cast<int>(f.confidence) + 1 != conf_filter) continue;
        }

        // Search text filter
        if (!search_str.empty())
        {
            std::string combined = f.title + " " + f.technical_explanation + " " + f.detection_method +
                                   " " + f.tool_attribution + " 0x" + to_hex_string(f.virtual_address) +
                                   " 0x" + to_hex_string(f.rva) + " 0x" + to_hex_string(f.file_offset);
            for (char &c : combined) c = static_cast<char>(std::tolower(c));
            if (combined.find(search_str) == std::string::npos) continue;
        }

        data->filtered_indices.push_back(i);
    }

    populate_findings_list(data);
}

static void populate_findings_list(ForensicsDialogData *data)
{
    SendMessageA(data->hListFindings, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(data->hListFindings);

    for (size_t row = 0; row < data->filtered_indices.size(); ++row)
    {
        size_t idx = data->filtered_indices[row];
        const auto &f = data->report.findings[idx];

        LVITEMA item = {};
        item.mask = LVIF_TEXT;
        item.iItem = static_cast<int>(row);
        item.iSubItem = 0;

        std::string sev_str = forensics_severity_to_string(f.severity);
        item.pszText = const_cast<char*>(sev_str.c_str());
        ListView_InsertItem(data->hListFindings, &item);

        std::string conf_str = forensics_confidence_to_string(f.confidence);
        ListView_SetItemText(data->hListFindings, static_cast<int>(row), 1, const_cast<char*>(conf_str.c_str()));

        std::string cat_str = forensics_category_to_string(f.category);
        ListView_SetItemText(data->hListFindings, static_cast<int>(row), 2, const_cast<char*>(cat_str.c_str()));

        std::string rva_off = (f.rva != 0) ? ("0x" + to_hex_string(f.rva)) : ("0x" + to_hex_string(f.file_offset));
        ListView_SetItemText(data->hListFindings, static_cast<int>(row), 3, const_cast<char*>(rva_off.c_str()));

        std::string va_str = (f.virtual_address != 0) ? ("0x" + to_hex_string(f.virtual_address)) : "-";
        ListView_SetItemText(data->hListFindings, static_cast<int>(row), 4, const_cast<char*>(va_str.c_str()));

        ListView_SetItemText(data->hListFindings, static_cast<int>(row), 5, const_cast<char*>(f.title.c_str()));

        std::string len_str = (f.length > 0) ? std::to_string(f.length) : "-";
        ListView_SetItemText(data->hListFindings, static_cast<int>(row), 6, const_cast<char*>(len_str.c_str()));

        std::string tool_str = !f.tool_attribution.empty() ? f.tool_attribution : f.detection_method;
        ListView_SetItemText(data->hListFindings, static_cast<int>(row), 7, const_cast<char*>(tool_str.c_str()));
    }

    SendMessageA(data->hListFindings, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(data->hListFindings, nullptr, TRUE);

    if (!data->filtered_indices.empty())
    {
        ListView_SetItemState(data->hListFindings, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        show_finding_details(data, 0);
    }
    else
    {
        SetWindowTextA(data->hEditExplanation, "No findings match the current filter.");
        SetWindowTextA(data->hEditDisasm, "");
    }
}

static void show_finding_details(ForensicsDialogData *data, int sel_item)
{
    if (sel_item < 0 || static_cast<size_t>(sel_item) >= data->filtered_indices.size())
    {
        SetWindowTextA(data->hEditExplanation, "");
        SetWindowTextA(data->hEditDisasm, "");
        return;
    }

    size_t idx = data->filtered_indices[static_cast<size_t>(sel_item)];
    const auto &f = data->report.findings[idx];

    std::ostringstream ss_exp;
    ss_exp << "=== " << f.title << " ===\r\n";
    ss_exp << "Category:   " << forensics_category_to_string(f.category) << "\r\n";
    ss_exp << "Severity:   " << forensics_severity_to_string(f.severity) << "\r\n";
    ss_exp << "Confidence: " << forensics_confidence_to_string(f.confidence) << "\r\n";
    if (!f.tool_attribution.empty())
    {
        ss_exp << "Tool Attribution: " << f.tool_attribution << "\r\n";
    }
    ss_exp << "Detection Method: " << f.detection_method << "\r\n";
    ss_exp << "Location:   File Offset 0x" << to_hex_string(f.file_offset);
    if (f.rva != 0) ss_exp << " | RVA 0x" << to_hex_string(f.rva);
    if (f.virtual_address != 0) ss_exp << " | VA 0x" << to_hex_string(f.virtual_address);
    ss_exp << "\r\n";
    if (f.length > 0) ss_exp << "Length:     " << f.length << " bytes\r\n";
    ss_exp << "Supporting Evidence: " << f.supporting_evidence << "\r\n\r\n";
    ss_exp << "Technical Explanation:\r\n" << f.technical_explanation << "\r\n";

    SetWindowTextA(data->hEditExplanation, ss_exp.str().c_str());

    std::ostringstream ss_dis;
    if (!f.disassembly.empty())
    {
        ss_dis << f.disassembly << "\r\n\r\n";
    }
    if (!f.current_bytes.empty())
    {
        ss_dis << "Current / Modified Bytes (" << f.current_bytes.size() << " bytes):\r\n";
        for (size_t i = 0; i < f.current_bytes.size(); ++i)
        {
            ss_dis << to_hex_string(f.current_bytes[i]) << " ";
            if ((i + 1) % 16 == 0) ss_dis << "\r\n";
        }
        ss_dis << "\r\n\r\n";
    }
    if (!f.original_bytes.empty())
    {
        ss_dis << "Original / Baseline Bytes (" << f.original_bytes.size() << " bytes):\r\n";
        for (size_t i = 0; i < f.original_bytes.size(); ++i)
        {
            ss_dis << to_hex_string(f.original_bytes[i]) << " ";
            if ((i + 1) % 16 == 0) ss_dis << "\r\n";
        }
        ss_dis << "\r\n";
    }
    SetWindowTextA(data->hEditDisasm, ss_dis.str().c_str());
}

static void navigate_to_selected_finding(ForensicsDialogData *data)
{
    int sel = ListView_GetNextItem(data->hListFindings, -1, LVNI_SELECTED);
    if (sel < 0 || static_cast<size_t>(sel) >= data->filtered_indices.size()) return;

    size_t idx = data->filtered_indices[static_cast<size_t>(sel)];
    const auto &f = data->report.findings[idx];

    uintptr_t target_addr = f.virtual_address;
    if (target_addr == 0 && f.rva != 0 && data->report.image_base != 0)
    {
        target_addr = data->report.image_base + f.rva;
    }

    if (target_addr == 0 && f.file_offset != 0)
    {
        target_addr = 0x100000000ULL + f.file_offset;
    }

    if (target_addr == 0) return;

    for (size_t i = 0; i < get_app_state().regions.size(); ++i)
    {
        const auto &reg = get_app_state().regions[i];
        if (target_addr >= reg.base && target_addr < reg.base + reg.size)
        {
            SIZE_T offset = target_addr - reg.base;
            SIZE_T page_off = (offset / VIEW_PAGE_SIZE) * VIEW_PAGE_SIZE;
            select_region_in_ui(i, page_off, offset);
            set_status("Forensics: Navigated to " + f.title + " at 0x" + to_hex_string(target_addr));
            SetForegroundWindow(get_app_state().hwnd_main);
            break;
        }
    }
}

static void on_export_json_dialog(HWND hwnd, ForensicsDialogData *data)
{
    if (data->report.findings.empty())
    {
        MessageBoxA(hwnd, "No forensics findings available to export.", "Export Forensics JSON", MB_OK | MB_ICONWARNING);
        return;
    }

    char file_buf[MAX_PATH] = "forensics_report.json";
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = "JSON Files (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = sizeof(file_buf);
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    ofn.lpstrDefExt = "json";
    ofn.lpstrTitle = "Save Forensics Report JSON";

    if (GetSaveFileNameA(&ofn))
    {
        std::string json_str = core::export_forensics_json(data->report, true);
        std::ofstream ofs(file_buf, std::ios::binary);
        if (ofs.is_open())
        {
            ofs.write(json_str.data(), json_str.size());
            ofs.close();
            MessageBoxA(hwnd, "Forensics JSON report exported successfully.", "Export Success", MB_OK | MB_ICONINFORMATION);
        }
        else
        {
            MessageBoxA(hwnd, "Failed to write to export file.", "Export Error", MB_OK | MB_ICONERROR);
        }
    }
}

static void on_add_to_timeline(HWND hwnd, ForensicsDialogData *data)
{
    if (data->report.findings.empty())
    {
        MessageBoxA(hwnd, "No forensics findings to add to timeline.", "Timeline Integration", MB_OK | MB_ICONWARNING);
        return;
    }

    bool added = core::record_forensics_to_timeline(get_app_state().timeline, data->report);
    if (added)
    {
        MessageBoxA(hwnd, "Critical and High forensics findings recorded to investigation timeline.", "Timeline Updated", MB_OK | MB_ICONINFORMATION);
    }
    else
    {
        MessageBoxA(hwnd, "No high or critical severity findings to record.", "Timeline", MB_OK | MB_ICONINFORMATION);
    }
}

// ============================================================================
// Window Procedure
// ============================================================================

LRESULT CALLBACK ForensicsDlgProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    ForensicsDialogData *data = reinterpret_cast<ForensicsDialogData*>(GetWindowLongPtrA(hwnd, GWLP_USERDATA));

    switch (msg)
    {
    case WM_CREATE:
    {
        auto *cs = reinterpret_cast<CREATESTRUCTA*>(lp);
        data = reinterpret_cast<ForensicsDialogData*>(cs->lpCreateParams);
        SetWindowLongPtrA(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(data));

        HINSTANCE hInst = cs->hInstance;
        const ThemeColors &tc = get_theme_colors(get_app_state().theme);

        const int M = 8;
        int y = M;

        // Row 1: Target Selector Bar
        HWND lblMode = CreateWindowA("STATIC", "Mode:", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                     M, y, 45, 24, hwnd, nullptr, hInst, nullptr);
        data->hComboMode = CreateWindowA("COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
                                         M + 50, y, 220, 140, hwnd, reinterpret_cast<HMENU>(ID_FREN_COMBO_MODE), hInst, nullptr);
        SendMessageA(data->hComboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Analyze Static Binary File"));
        SendMessageA(data->hComboMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Analyze Live Process vs Disk"));
        SendMessageA(data->hComboMode, CB_SETCURSEL, (get_app_state().current_pid != 0 ? 1 : 0), 0);

        HWND lblPath = CreateWindowA("STATIC", "Target Path:", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                     M + 280, y, 80, 24, hwnd, nullptr, hInst, nullptr);
        data->hEditPath = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP,
                                        M + 365, y, 360, 24, hwnd, reinterpret_cast<HMENU>(ID_FREN_EDIT_PATH), hInst, nullptr);

        data->hBtnBrowse = CreateWindowA("BUTTON", "Browse...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP,
                                         M + 735, y, 75, 24, hwnd, reinterpret_cast<HMENU>(ID_FREN_BTN_BROWSE), hInst, nullptr);

        data->hBtnAnalyze = CreateWindowA("BUTTON", "Run Forensics", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON | WS_TABSTOP,
                                          M + 818, y, 98, 24, hwnd, reinterpret_cast<HMENU>(ID_FREN_BTN_ANALYZE), hInst, nullptr);

        data->hBtnCancel = CreateWindowA("BUTTON", "Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP | WS_DISABLED,
                                         M + 922, y, 65, 24, hwnd, reinterpret_cast<HMENU>(ID_FREN_BTN_CANCEL), hInst, nullptr);

        y += 32;

        // Row 2: Overview Box
        data->hLblOverview = CreateWindowA("STATIC", "Configure target and click 'Run Forensics' to begin analysis.",
                                           WS_CHILD | WS_VISIBLE | SS_LEFT | WS_BORDER,
                                           M, y, 987, 56, hwnd, nullptr, hInst, nullptr);
        y += 64;

        // Row 3: Filter Bar
        HWND lblCat = CreateWindowA("STATIC", "Category:", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                    M, y, 60, 22, hwnd, nullptr, hInst, nullptr);
        data->hComboCatFilter = CreateWindowA("COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
                                              M + 65, y, 160, 180, hwnd, reinterpret_cast<HMENU>(ID_FREN_COMBO_CAT_FILTER), hInst, nullptr);
        SendMessageA(data->hComboCatFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("All Categories"));
        SendMessageA(data->hComboCatFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Binary Modification"));
        SendMessageA(data->hComboCatFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Patch Pattern"));
        SendMessageA(data->hComboCatFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Debugger Artifact"));
        SendMessageA(data->hComboCatFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Memory Modification"));
        SendMessageA(data->hComboCatFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Inline Hook"));
        SendMessageA(data->hComboCatFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("PE Structural Anomaly"));
        SendMessageA(data->hComboCatFilter, CB_SETCURSEL, 0, 0);

        HWND lblSev = CreateWindowA("STATIC", "Severity:", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                    M + 235, y, 55, 22, hwnd, nullptr, hInst, nullptr);
        data->hComboSevFilter = CreateWindowA("COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
                                              M + 295, y, 120, 160, hwnd, reinterpret_cast<HMENU>(ID_FREN_COMBO_SEV_FILTER), hInst, nullptr);
        SendMessageA(data->hComboSevFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("All Severities"));
        SendMessageA(data->hComboSevFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Critical"));
        SendMessageA(data->hComboSevFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("High"));
        SendMessageA(data->hComboSevFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Medium"));
        SendMessageA(data->hComboSevFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Low"));
        SendMessageA(data->hComboSevFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Informational"));
        SendMessageA(data->hComboSevFilter, CB_SETCURSEL, 0, 0);

        HWND lblConf = CreateWindowA("STATIC", "Confidence:", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                     M + 425, y, 70, 22, hwnd, nullptr, hInst, nullptr);
        data->hComboConfFilter = CreateWindowA("COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
                                               M + 500, y, 125, 140, hwnd, reinterpret_cast<HMENU>(ID_FREN_COMBO_CONF_FILTER), hInst, nullptr);
        SendMessageA(data->hComboConfFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("All Confidences"));
        SendMessageA(data->hComboConfFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Confirmed"));
        SendMessageA(data->hComboConfFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("High"));
        SendMessageA(data->hComboConfFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Medium"));
        SendMessageA(data->hComboConfFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Low"));
        SendMessageA(data->hComboConfFilter, CB_SETCURSEL, 0, 0);

        HWND lblSrch = CreateWindowA("STATIC", "Filter:", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                     M + 635, y, 40, 22, hwnd, nullptr, hInst, nullptr);
        data->hEditSearch = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP,
                                          M + 680, y, 307, 22, hwnd, reinterpret_cast<HMENU>(ID_FREN_EDIT_SEARCH), hInst, nullptr);

        y += 28;

        // Row 4: Findings ListView
        data->hListFindings = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                                             WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP,
                                             M, y, 987, 260, hwnd, reinterpret_cast<HMENU>(ID_FREN_LIST_FINDINGS), hInst, nullptr);

        ListView_SetExtendedListViewStyle(data->hListFindings, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

        LVCOLUMNA col = {};
        col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;

        col.pszText = const_cast<char*>("Severity"); col.cx = 65; col.iSubItem = 0; ListView_InsertColumn(data->hListFindings, 0, &col);
        col.pszText = const_cast<char*>("Confidence"); col.cx = 85; col.iSubItem = 1; ListView_InsertColumn(data->hListFindings, 1, &col);
        col.pszText = const_cast<char*>("Category"); col.cx = 145; col.iSubItem = 2; ListView_InsertColumn(data->hListFindings, 2, &col);
        col.pszText = const_cast<char*>("RVA / Offset"); col.cx = 110; col.iSubItem = 3; ListView_InsertColumn(data->hListFindings, 3, &col);
        col.pszText = const_cast<char*>("Address"); col.cx = 120; col.iSubItem = 4; ListView_InsertColumn(data->hListFindings, 4, &col);
        col.pszText = const_cast<char*>("Title / Finding"); col.cx = 250; col.iSubItem = 5; ListView_InsertColumn(data->hListFindings, 5, &col);
        col.pszText = const_cast<char*>("Len"); col.cx = 50; col.iSubItem = 6; ListView_InsertColumn(data->hListFindings, 6, &col);
        col.pszText = const_cast<char*>("Tool / Detection Method"); col.cx = 160; col.iSubItem = 7; ListView_InsertColumn(data->hListFindings, 7, &col);

        y += 268;

        // Row 5: Detailed Evidence Split Panes
        data->hEditExplanation = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "Select a finding above to view technical evidence and explanation.",
                                                 WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                                                 M, y, 485, 175, hwnd, reinterpret_cast<HMENU>(ID_FREN_EDIT_EXPLANATION), hInst, nullptr);

        data->hEditDisasm = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                                            M + 495, y, 492, 175, hwnd, reinterpret_cast<HMENU>(ID_FREN_EDIT_DISASM), hInst, nullptr);

        y += 183;

        // Row 6: Status & Bottom Bar
        data->hLblStatus = CreateWindowA("STATIC", "Ready", WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE | SS_LEFTNOWORDWRAP,
                                         M, y + 2, 480, 24, hwnd, nullptr, hInst, nullptr);

        data->hBtnGoto = CreateWindowA("BUTTON", "Go To in Hex View", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP,
                                       495, y, 130, 26, hwnd, reinterpret_cast<HMENU>(ID_FREN_BTN_GOTO), hInst, nullptr);

        data->hBtnExportJson = CreateWindowA("BUTTON", "Export JSON...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP,
                                             635, y, 110, 26, hwnd, reinterpret_cast<HMENU>(ID_FREN_BTN_EXPORT_JSON), hInst, nullptr);

        data->hBtnAddTimeline = CreateWindowA("BUTTON", "Add to Timeline", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP,
                                              755, y, 125, 26, hwnd, reinterpret_cast<HMENU>(ID_FREN_BTN_ADD_TIMELINE), hInst, nullptr);

        data->hBtnClose = CreateWindowA("BUTTON", "Close", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP,
                                        890, y, 95, 26, hwnd, reinterpret_cast<HMENU>(ID_FREN_BTN_CLOSE), hInst, nullptr);

        // Fonts
        HFONT uif = get_app_state().ui_font;
        HFONT mono = get_app_state().mono_font;
        HWND all_ctrls[] = {
            lblMode, data->hComboMode, lblPath, data->hEditPath, data->hBtnBrowse, data->hBtnAnalyze, data->hBtnCancel,
            data->hLblOverview, lblCat, data->hComboCatFilter, lblSev, data->hComboSevFilter, lblConf, data->hComboConfFilter,
            lblSrch, data->hEditSearch, data->hLblStatus, data->hBtnGoto, data->hBtnExportJson, data->hBtnAddTimeline, data->hBtnClose
        };
        for (HWND c : all_ctrls)
        {
            if (c) SendMessageA(c, WM_SETFONT, reinterpret_cast<WPARAM>(uif), TRUE);
        }
        SendMessageA(data->hListFindings, WM_SETFONT, reinterpret_cast<WPARAM>(mono), TRUE);
        SendMessageA(data->hEditExplanation, WM_SETFONT, reinterpret_cast<WPARAM>(mono), TRUE);
        SendMessageA(data->hEditDisasm, WM_SETFONT, reinterpret_cast<WPARAM>(mono), TRUE);

        // Theme colors
        if (get_app_state().theme == AppTheme::Dark)
        {
            ListView_SetBkColor(data->hListFindings, tc.bg_control);
            ListView_SetTextBkColor(data->hListFindings, tc.bg_control);
            ListView_SetTextColor(data->hListFindings, tc.text_normal);
        }
        else
        {
            ListView_SetBkColor(data->hListFindings, RGB(255, 255, 255));
            ListView_SetTextBkColor(data->hListFindings, RGB(255, 255, 255));
            ListView_SetTextColor(data->hListFindings, RGB(0, 0, 0));
        }

        return 0;
    }

    case WM_COMMAND:
    {
        WORD id = LOWORD(wp);
        WORD code = HIWORD(wp);

        if (id == ID_FREN_BTN_BROWSE)
        {
            char file_buf[MAX_PATH] = {};
            OPENFILENAMEA ofn = {};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "PE Executables & Binaries (*.exe;*.dll;*.sys;*.*)\0*.exe;*.dll;*.sys;*.*\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = file_buf;
            ofn.nMaxFile = sizeof(file_buf);
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            ofn.lpstrTitle = "Select Executable File for Forensics Analysis";

            if (GetOpenFileNameA(&ofn))
            {
                SetWindowTextA(data->hEditPath, file_buf);
            }
        }
        else if (id == ID_FREN_BTN_ANALYZE)
        {
            start_analysis(hwnd, data);
        }
        else if (id == ID_FREN_BTN_CANCEL)
        {
            cancel_analysis(data);
        }
        else if (id == ID_FREN_COMBO_CAT_FILTER || id == ID_FREN_COMBO_SEV_FILTER || id == ID_FREN_COMBO_CONF_FILTER)
        {
            if (code == CBN_SELCHANGE) update_findings_filter(data);
        }
        else if (id == ID_FREN_EDIT_SEARCH && code == EN_CHANGE)
        {
            update_findings_filter(data);
        }
        else if (id == ID_FREN_BTN_GOTO)
        {
            navigate_to_selected_finding(data);
        }
        else if (id == ID_FREN_BTN_EXPORT_JSON)
        {
            on_export_json_dialog(hwnd, data);
        }
        else if (id == ID_FREN_BTN_ADD_TIMELINE)
        {
            on_add_to_timeline(hwnd, data);
        }
        else if (id == ID_FREN_BTN_CLOSE || id == IDCANCEL)
        {
            DestroyWindow(hwnd);
        }
        return 0;
    }

    case WM_NOTIFY:
    {
        auto *nm = reinterpret_cast<NMHDR*>(lp);
        if (nm->idFrom == ID_FREN_LIST_FINDINGS)
        {
            if (nm->code == LVN_ITEMCHANGED)
            {
                auto *nmi = reinterpret_cast<NMLISTVIEW*>(lp);
                if ((nmi->uNewState & LVIS_SELECTED) && !(nmi->uOldState & LVIS_SELECTED))
                {
                    show_finding_details(data, nmi->iItem);
                }
            }
            else if (nm->code == NM_DBLCLK)
            {
                navigate_to_selected_finding(data);
            }
        }
        return 0;
    }

    case WM_FORENSICS_PROGRESS:
    {
        if (data)
        {
            std::string msg = data->progress_status + " (" + std::to_string(static_cast<int>(data->progress_pct * 100)) + "%)";
            SetWindowTextA(data->hLblStatus, msg.c_str());
        }
        return 0;
    }

    case WM_FORENSICS_COMPLETE:
    {
        if (data)
        {
            data->is_analyzing.store(false);
            EnableWindow(data->hBtnAnalyze, TRUE);
            EnableWindow(data->hBtnCancel, FALSE);
            EnableWindow(data->hBtnBrowse, TRUE);
            EnableWindow(data->hComboMode, TRUE);

            if (data->hWorkerThread)
            {
                CloseHandle(data->hWorkerThread);
                data->hWorkerThread = nullptr;
            }

            if (data->scan_success)
            {
                update_overview_label(data);
                update_findings_filter(data);

                char status[256];
                std::snprintf(status, sizeof(status), "Analysis complete: %zu findings (%zu CRIT, %zu HIGH, %zu MED, %zu LOW) | %zu Confirmed",
                              data->report.findings.size(),
                              data->report.count_critical,
                              data->report.count_high,
                              data->report.count_medium,
                              data->report.count_low,
                              data->report.count_confirmed);
                SetWindowTextA(data->hLblStatus, status);
            }
            else
            {
                std::string err = "Analysis failed: " + data->scan_error;
                SetWindowTextA(data->hLblStatus, err.c_str());
                MessageBoxA(hwnd, err.c_str(), "Forensics Error", MB_OK | MB_ICONERROR);
            }
        }
        return 0;
    }

    case WM_DESTROY:
    {
        if (data)
        {
            if (data->is_analyzing.load())
            {
                data->abort_flag.store(true);
                if (data->hWorkerThread)
                {
                    WaitForSingleObject(data->hWorkerThread, 1000);
                    CloseHandle(data->hWorkerThread);
                    data->hWorkerThread = nullptr;
                }
            }
            delete data;
        }
        return 0;
    }
    }

    return DefWindowProcA(hwnd, msg, wp, lp);
}

void open_forensics_dialog(HWND hParent, const std::string &initial_file)
{
    HINSTANCE hInst = GetModuleHandleA(nullptr);

    WNDCLASSEXA wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = ForensicsDlgProc;
    wc.hInstance = hInst;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = "DeadeyeForensicsDlg";
    wc.hCursor = LoadCursorA(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconA(nullptr, IDI_APPLICATION);
    RegisterClassExA(&wc);

    auto *data = new ForensicsDialogData();

    RECT parent_rc = {};
    GetWindowRect(hParent, &parent_rc);
    int w = 1015, h = 675;
    int x = parent_rc.left + (parent_rc.right - parent_rc.left - w) / 2;
    int y = parent_rc.top + (parent_rc.bottom - parent_rc.top - h) / 2;
    if (x < 10) x = 10;
    if (y < 10) y = 10;

    HWND hDlg = CreateWindowExA(WS_EX_DLGMODALFRAME, "DeadeyeForensicsDlg", "Binary Modification Forensics & Patch Analysis",
                                WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                                x, y, w, h, hParent, nullptr, hInst, data);

    if (!hDlg)
    {
        delete data;
        return;
    }

    // Populate initial path if available
    std::string path_to_set = initial_file;
    if (path_to_set.empty())
    {
        if (get_app_state().current_source)
        {
            path_to_set = get_app_state().current_source->get_file_path();
        }
    }
    if (!path_to_set.empty())
    {
        SetWindowTextA(data->hEditPath, path_to_set.c_str());
    }

    // Apply Dark Mode if active
    if (get_app_state().theme == AppTheme::Dark)
    {
        set_window_dark_mode(hDlg, true);
    }
}

} // namespace gui
