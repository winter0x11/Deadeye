// src/main.cpp
// Deadeye Defensive Process Memory Triage Scanner
// Application Entry Point

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <shellapi.h>
#include <io.h>
#include <fcntl.h>
#include <string>
#include <vector>
#include <iostream>
#include <cstdio>

#include "core/util.hpp"
#include "core/layout.hpp"
#include "gui/app.hpp"

#ifdef _MSC_VER
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#endif

static void print_cli_help()
{
    std::cout << "Deadeye - Defensive Process Memory Triage Scanner\n\n"
              << "Usage (GUI Mode):\n"
              << "  Deadeye.exe\n\n"
              << "Usage (CLI Layout View):\n"
              << "  Deadeye.exe --layout <pid|process_name> [options]\n\n"
              << "Options:\n"
              << "  -l, --layout <pid|name>  Enumerate virtual address space layout & allocation groups\n"
              << "  -x, --exec-only          Show only executable memory regions/groups\n"
              << "  -p, --private-only       Show only private memory regions/groups\n"
              << "      --json               Output layout analysis in JSON format\n"
              << "  -h, --help               Display this help text and exit\n";
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow)
{
    (void)hPrevInstance;
    (void)lpCmdLine;

    // Acquire SeDebugPrivilege so elevated runs can inspect system services
    enable_debug_privilege();

    // Parse command line arguments
    int argc = 0;
    LPWSTR *argv_w = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv_w != nullptr)
    {
        bool has_cli_flag = false;
        std::string layout_target;
        core::LayoutFilterOptions filters;
        bool json_output = false;
        bool show_help = false;

        for (int i = 1; i < argc; ++i)
        {
            char arg_buf[MAX_PATH] = {};
            WideCharToMultiByte(CP_UTF8, 0, argv_w[i], -1, arg_buf, sizeof(arg_buf), nullptr, nullptr);
            std::string arg = arg_buf;

            if (arg == "--help" || arg == "-h" || arg == "/?")
            {
                has_cli_flag = true;
                show_help = true;
            }
            else if (arg == "--layout" || arg == "-l")
            {
                has_cli_flag = true;
                if (i + 1 < argc)
                {
                    i++;
                    char val_buf[MAX_PATH] = {};
                    WideCharToMultiByte(CP_UTF8, 0, argv_w[i], -1, val_buf, sizeof(val_buf), nullptr, nullptr);
                    layout_target = val_buf;
                }
            }
            else if (arg.rfind("--layout=", 0) == 0)
            {
                has_cli_flag = true;
                layout_target = arg.substr(9);
            }
            else if (arg == "--exec-only" || arg == "-x")
            {
                filters.executable_only = true;
            }
            else if (arg == "--private-only" || arg == "-p")
            {
                filters.private_only = true;
            }
            else if (arg == "--json")
            {
                json_output = true;
            }
        }
        LocalFree(argv_w);

        if (has_cli_flag)
        {
            // Check if standard handles were redirected by caller (e.g. pipe, file, CI/subprocess)
            HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
            bool stdout_redirected = (hStdOut != INVALID_HANDLE_VALUE && hStdOut != nullptr &&
                                      GetFileType(hStdOut) != FILE_TYPE_UNKNOWN);
            if (stdout_redirected)
            {
                int fd_out = _open_osfhandle(reinterpret_cast<intptr_t>(hStdOut), _O_TEXT);
                if (fd_out != -1)
                {
                    FILE *fp = _fdopen(fd_out, "w");
                    if (fp) { *stdout = *fp; setvbuf(stdout, nullptr, _IONBF, 0); }
                }
            }

            HANDLE hStdErr = GetStdHandle(STD_ERROR_HANDLE);
            bool stderr_redirected = (hStdErr != INVALID_HANDLE_VALUE && hStdErr != nullptr &&
                                      GetFileType(hStdErr) != FILE_TYPE_UNKNOWN);
            if (stderr_redirected)
            {
                int fd_err = _open_osfhandle(reinterpret_cast<intptr_t>(hStdErr), _O_TEXT);
                if (fd_err != -1)
                {
                    FILE *fp = _fdopen(fd_err, "w");
                    if (fp) { *stderr = *fp; setvbuf(stderr, nullptr, _IONBF, 0); }
                }
            }

            // If either handle was not redirected, attach to the parent console or allocate
            if (!stdout_redirected || !stderr_redirected)
            {
                if (AttachConsole(ATTACH_PARENT_PROCESS) || AllocConsole())
                {
                    if (!stdout_redirected)
                    {
                        FILE *fp_out = nullptr;
                        freopen_s(&fp_out, "CONOUT$", "w", stdout);
                        if (stdout) setvbuf(stdout, nullptr, _IONBF, 0);
                    }
                    if (!stderr_redirected)
                    {
                        FILE *fp_err = nullptr;
                        freopen_s(&fp_err, "CONOUT$", "w", stderr);
                        if (stderr) setvbuf(stderr, nullptr, _IONBF, 0);
                    }
                }
            }

            if (show_help)
            {
                print_cli_help();
                std::fflush(stdout);
                return 0;
            }

            if (!layout_target.empty())
            {
                int exit_code = core::execute_cli_layout(layout_target, filters, json_output);
                std::fflush(stdout);
                std::fflush(stderr);
                return exit_code;
            }
            else
            {
                std::cerr << "[-] Error: --layout requires a target PID or process name.\n";
                print_cli_help();
                std::fflush(stderr);
                return 1;
            }
        }
    }

    return gui::run_gui(hInstance, nCmdShow);
}
