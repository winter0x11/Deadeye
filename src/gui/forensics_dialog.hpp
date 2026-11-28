// src/gui/forensics_dialog.hpp
// Deadeye Binary Modification Forensics & Patch Pattern Analysis Dialog
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <string>

namespace gui {

LRESULT CALLBACK ForensicsDlgProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
void open_forensics_dialog(HWND hParent, const std::string &initial_file = "");

} // namespace gui
