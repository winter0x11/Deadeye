# Deadeye Binary Modification Forensics & Patch Pattern Analysis

## Overview

The **Binary Modification Forensics** subsystem provides specialized, evidence-based reverse-engineering triage capabilities in Deadeye. It identifies, analyzes, and correlates evidence of:
- **Binary Patching & Code Modifications**: Modified opcodes, NOP sleds, forced returns, zero-displacement jumps, and altered prologues.
- **PE Structural Anomalies**: Checksum mismatches, timestomping, writable executable sections (W^X / DEP violations), abnormal slack space (code caves), and appended overlays.
- **Debugger & Tool Fingerprinting**: Documented artifacts left by reverse-engineering tools (x64dbg, OllyDbg, WinDbg, IDA Pro, Ghidra, ScyllaHide, CFF Explorer).
- **Memory vs. Disk Image Verification**: Byte-level differential analysis between loaded process memory and the original on-disk PE image, accounting for ASLR relocation deltas, import binding, and legitimate loader fixups.

---

## 1. Detection Mechanisms & Underlying Evidence

### 1.1 PE Header & Checksum Anomaly Detection
- **Mechanism**: Calculates the official Microsoft 16-bit word PE checksum over the entire binary (zeroing the `CheckSum` field in `IMAGE_OPTIONAL_HEADER`) and adds the file length. Compares the computed value against `OptionalHeader.CheckSum`.
- **Evidence**:
  - `OptionalHeader.CheckSum != 0` AND `OptionalHeader.CheckSum != CalculatedCheckSum`.
- **Significance**: While user-mode EXEs are not strictly required by the Windows loader to have a valid checksum, compilers calculate and store this field at build time. When a non-zero checksum does not match, it is conclusive mathematical proof that the binary was hex-edited or modified post-link without recalculating the checksum.

### 1.2 Timestamp Anomalies & Timestomping
- **Mechanism**: Inspects `IMAGE_FILE_HEADER.TimeDateStamp`.
- **Evidence**:
  - `TimeDateStamp == 0`: Identifies scrubbed or anonymized build artifacts.
  - `TimeDateStamp > current_time + 86400`: Flags future timestamps indicative of manual timestomping.
  - `TimeDateStamp == 0x2A425E19`: Identifies the documented static linker timestamp emitted by Borland Delphi / C++ Builder (1992-06-19 22:22:17 UTC) and classifies it as **Informational** rather than suspicious.

### 1.3 Section Characteristics & Permission Inconsistencies
- **Mechanism**: Inspects `IMAGE_SECTION_HEADER.Characteristics` for each section.
- **Evidence**:
  - `IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE`: Flags Writable + Executable (RWX) sections (DEP violation, self-modifying code, unpacked staging buffers).
  - Executable data sections: Non-code sections (`.data`, `.rdata`, `.rsrc`, `.reloc`) configured with execute permissions.
  - Injected section names: Names matching known patcher, packer, or rebuild tools (`.patch`, `.hook`, `.newtext`, `.scylla`, `.cff`, `.lordpe`).
  - Count of executable sections: Flags binaries declaring multiple executable sections (`count(MEM_EXECUTE) > 1`).

### 1.4 Code Cave & Slack Space Analysis
- **Mechanism**: Compares `IMAGE_SECTION_HEADER.SizeOfRawData` against `Misc.VirtualSize`.
- **Evidence**:
  - File slack size = `SizeOfRawData - VirtualSize`. When slack space in an executable section exceeds 16 bytes and contains non-zero bytes (specifically machine instructions like `0x90`, `0xCC`, `0xE9`, `0x55`, or detour trampolines), it is flagged as a potential hidden code cave used to host inline patches without expanding the PE file.

### 1.5 Appended Overlay Content
- **Mechanism**: Calculates `max_raw_end = max(sec.PointerToRawData + sec.SizeOfRawData)` across all section headers and compares against physical file length.
- **Evidence**:
  - `file_size > max_raw_end`.
  - Determines overlay byte length, Shannon entropy, and magic header bytes (detecting embedded MZ/PE, ZIP, RAR, 7-Zip, or WinDbg Minidump headers).

### 1.6 Instruction-Aware Patch Pattern Analysis
Rather than naive substring searches, the forensics engine parses code streams instruction by instruction:
- **NOP Sequences**: Runs of $\ge 5$ consecutive `0x90` or multi-byte NOPs (`0F 1F ...`, `66 90`) that do not align with benign compiler function boundary padding.
- **INT3 Clusters**: Runs of $\ge 4$ consecutive `0xCC` or `0xCD 0x03` instructions.
- **Zero-Displacement Jumps (`EB 00`)**: An unconditional short jump with 0 offset (`JMP $+2`). Compilers never emit this instruction; it is the universal signature of replacing a 2-byte conditional jump (`74 xx` JZ) with a non-branching no-op without shifting code offsets.
- **Forced Return Overrides**: Immediate return sequences at function entry points (`31 C0 C3` / `xor eax, eax; ret` or `B8 01 00 00 00 C3` / `mov eax, 1; ret`) commonly patched in to force authorization routines to return success.

---

## 2. Debugger & Tool Fingerprint Database

The forensics engine maintains an internal signature repository of documented reverse-engineering artifacts:

| Tool | Signature ID | Artifact Description | Known Limitations |
| :--- | :--- | :--- | :--- |
| **x64dbg / x32dbg** | `SIG_X64DBG_DB_REF` | Database references (`.dd64` / `.dd32`) in metadata | Appears if debug notes or export paths were saved |
| **x64dbg** | `SIG_X64DBG_1337_PATCH` | 1337 patch table header format | Only present when patch tables are embedded |
| **Scylla / x64dbg** | `SIG_SCYLLA_SECTION` | `.scylla` section added during IAT dumping | Explicitly injected during memory dump rebuilding |
| **ScyllaHide** | `SIG_SCYLLAHIDE_HOOK` | ScyllaHide anti-anti-debug hooking stubs | Appears when binary was dumped while hooker was active |
| **TitanEngine** | `SIG_TITANENGINE_REF` | TitanEngine core library string / import references | Used by unpackers and early x64dbg components |
| **OllyDbg** | `SIG_OLLYDBG_UDD_REF` | OllyDbg module session database (`.udd`) | Found in unpacked stubs preserving Olly paths |
| **OllyDbg** | `SIG_OLLYDBG_BP_PAD` | Breakpoint padding boundary patterns | Generic INT3 padding can occur in debug builds |
| **OllyDbg** | `SIG_OLLYADVANCED_REF` | Olly Advanced plugin signatures | Present if dumped or patched via Olly Advanced |
| **WinDbg** | `SIG_WINDBG_BREAK_STUB` | Programmatic break opcode (`CD 03`) | CD 03 is a 2-byte explicit INT 3 opcode |
| **WinDbg** | `SIG_WINDBG_MINIDUMP` | Appended Microsoft crash dump header (`MDMP`) | Can occur if crash dump is concatenated |
| **IDA Pro** | `SIG_IDA_DB_REF` | Database references (`.idb` / `.i64`) in strings | Appears in PDB paths or project export comments |
| **IDA Pro** | `SIG_IDA_PATCH_MARKER` | `Patched by IDA` / `IDA:` binary diff markers | Emitted by IDA's "Apply patches to input file" |
| **IDA Pro** | `SIG_HEXRAYS_LUMINA` | Hex-Rays Lumina / FLIRT pattern metadata | Present when Lumina signatures are retained |
| **Ghidra** | `SIG_GHIDRA_PROJECT_REF`| Project file references (`.gpr` / `.rep`) | Appears when exporting projects with debug paths |
| **Ghidra** | `SIG_GHIDRA_DECOMP_MARKER` | Ghidra decompiler / script tags | Emitted by Ghidra export scripts |
| **CFF Explorer** | `SIG_CFF_EXPLORER_SECTION`| `.cff` section header | Appended by CFF Explorer Section Editor |
| **LordPE** | `SIG_LORDPE_SECTION` | `.lordpe` section header | Appended by LordPE rebuild engine |

---

## 3. How to Add New Debugger Fingerprints

To add a new signature to Deadeye:

1. Open `src/core/forensics.cpp`.
2. Locate the `kSignatures` table inside `get_debugger_signature_database()`.
3. Add a new `DebuggerArtifactSignature` entry:
   ```cpp
   {
       "Tool Name",
       "Artifact Description",
       "SIG_UNIQUE_RULE_ID",
       "Applicable Target Types (e.g. PE x86/x64, Memory)",
       "Reference Documentation or Source URL",
       "Known Limitations / Potential False-Positive Context",
       ForensicsConfidence::Confirmed // or High, Medium
   }
   ```
4. If the artifact has a binary pattern or string, wire the pattern check into `analyze_tool_and_debugger_signatures()`.

---

## 4. Memory vs. Disk Differential Analysis

### 4.1 How It Works
When investigating a live process (`PID`) alongside its on-disk executable:
1. **ASLR Relocation Delta**: Computes `delta = live_base_address - preferred_image_base`.
2. **Relocation Filtering**: Reads the on-disk base relocation table (`.reloc`). For every relocation fixup (e.g. `IMAGE_REL_BASED_DIR64` or `HIGHLOW`), the expected 4-byte or 8-byte live value is `disk_value + delta`. Bytes matching this expected fixup are classified as legitimate loader relocations, not patches.
3. **Import Address Table (IAT) Resolution**: Reads the on-disk Import Directory. IAT slots in memory are populated with dynamic API addresses by `ntdll!LdrInitializeProcess`. The engine validates whether the pointer targets the legitimate exported address of the corresponding DLL. Hijacked or hooked IAT entries targeting private memory or unexpected modules are classified as Critical IAT hooks.
4. **Modified Code & Inline Hooks**: Any remaining differences in executable sections (`.text`) represent post-launch modifications. If the instruction begins with an unconditional jump (`E9`, `EB`, `FF /4`) or call (`E8`, `FF /2`) near function entry, the engine resolves the target address and identifies:
   - Target Module (e.g. `user32.dll`, `kernel32.dll`, or `Unbacked / Unknown`).
   - Memory Allocation Type (`MEM_IMAGE`, `MEM_PRIVATE`, or `MEM_MAPPED`).

### 4.2 Interpreting Memory vs. Disk Mismatches

- **InlineHook**: Direct control flow detour in executable code. If the target is in `MEM_PRIVATE` or an unbacked memory region, it indicates a rootkit, user-mode hook (EDR hook, game cheat detour, or malware API hook).
- **ModifiedExecutableCode**: Byte alterations in code that are not trampolines (e.g., inline byte patches, disabled checks).
- **RelocationResolved**: Normal ASLR adjustment applied by the Windows PE loader.
- **ImportAddressTable**: Standard dynamic binding of DLL APIs.

---

## 5. False-Positive Scenarios & Limitations

1. **Compiler Alignment Padding**:
   - *Scenario*: Compilers emit runs of `0x90` (NOP) or `0xCC` (INT3) to align function entry points to 16-byte boundaries.
   - *Mitigation*: Deadeye checks if the sequence is preceded by a return instruction (`RET` / `JMP`) and terminates on a 16-byte boundary. Such sequences are downgraded to `Informational` or ignored.
2. **Hotpatch Prologues**:
   - *Scenario*: Windows system binaries compiled with Microsoft Hotpatching support include `8B FF` (`mov edi, edi`) at function entry preceded by 5 NOPs.
   - *Mitigation*: Recognized as `is_legitimate_hotpatch` and separated from malicious inline hooks.
3. **Control Flow Guard (CFG)**:
   - *Scenario*: Visual Studio CFG inserts indirect dispatch pointers (`__guard_check_icall_fptr`) that are updated at runtime.
   - *Mitigation*: Checked against the load config directory (`IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`).
